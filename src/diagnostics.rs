//! Fixed, read-only network checks. A hub supplies identifiers, never a URL,
//! command, credential, mail recipient or arbitrary TCP destination.
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use futures_util::{stream, StreamExt};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    id: u64,
    families: Vec<u8>,
    media: Vec<String>,
    quality: bool,
    smtp: bool,
    #[serde(default)]
    smtp_matrix: bool,
    #[serde(default)]
    dns_check: bool,
    concurrency: usize,
    timeout: u64,
    retries: u8,
}

const SITES: &[(&str, &str)] = &[
    ("netflix", "https://www.netflix.com/title/81280792"),
    ("netflix_cdn", "https://api.fast.com/netflix/speedtest/v2"),
    ("disney", "https://www.disneyplus.com/"),
    ("youtube", "https://www.youtube.com/premium"),
    ("youtube_cdn", "https://redirector.googlevideo.com/report_mapping"),
    ("prime", "https://www.primevideo.com/"),
    ("tvb", "https://uapisfm.tvbanywhere.com.sg/geoip/check/platform/android"),
    ("iqiyi", "https://www.iq.com/"),
    ("bilibili", "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&ep_id=307247&qn=0"),
    ("spotify", "https://www.spotify.com/signup/"),
    ("apple", "https://music.apple.com/"),
    ("chatgpt", "https://chatgpt.com/"),
    ("gemini", "https://gemini.google.com/"),
    ("claude", "https://claude.ai/"),
    ("copilot", "https://copilot.microsoft.com/"),
    ("tiktok", "https://www.tiktok.com/"),
    ("instagram", "https://www.instagram.com/"),
    ("reddit", "https://www.reddit.com/"),
    ("steam", "https://store.steampowered.com/api/appdetails?appids=620&filters=price_overview"),
    ("google", "https://www.google.com/"),
    ("bing", "https://www.bing.com/search?q=weather"),
    (
        "wikipedia",
        "https://zh.wikipedia.org/w/api.php?action=query&meta=userinfo&uiprop=blockinfo%7Crights&format=json",
    ),
];

impl Job {
    pub fn parse(value: Value) -> Option<Self> {
        let j: Self = serde_json::from_value(value).ok()?;
        if !matches!(j.families.as_slice(), [4] | [6] | [4, 6])
            || !(1..=6).contains(&j.concurrency)
            || !(3..=20).contains(&j.timeout)
            || j.retries > 2
            || (j.smtp && !j.quality)
            || (j.smtp_matrix && !j.smtp)
            || j.media.len() > SITES.len()
            || j.media
                .iter()
                .enumerate()
                .any(|(i, k)| !SITES.iter().any(|(id, _)| id == k) || j.media[..i].contains(k))
        {
            return None;
        }
        Some(j)
    }

    pub async fn run(self) -> Value {
        let mut reports = vec![];
        for &family in &self.families {
            let v6 = family == 6;
            let local: IpAddr = if v6 {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            };
            let client = Client::builder()
                .no_proxy()
                .gzip(true)
                .local_address(local)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("Mozilla/5.0 (compatible; MonitorAgent/1.0; +https://github.com/mghts/agent)")
                .timeout(Duration::from_secs(self.timeout))
                .build();
            // Still send a complete row if one family is unavailable. Dropping
            // it would cause the hub to discard a perfectly good other family.
            if client.is_err() || no_route(v6) {
                let reason = if client.is_err() { "network" } else { "no_route" };
                let media: BTreeMap<_, _> = self.media.iter().map(|id| (id, unknown(reason))).collect();
                reports.push(json!({"family":family,"ip":null,"smtp":null,"media":media}));
                continue;
            }
            let Ok(client) = client else { continue };
            let ip = if self.quality { exit_ip(&client, v6, self.timeout).await } else { None };
            // Failure of one IP echo service must not suppress other providers.
            let smtp = if self.smtp { Some(smtp(v6, self.timeout, self.smtp_matrix).await) } else { None };
            let media: BTreeMap<_, _> = stream::iter(self.media.clone())
                .map(|id| {
                    let client = &client;
                    let retries = self.retries;
                    let budget = self.timeout;
                    let dns_check = self.dns_check;
                    async move {
                        let mut result = unknown("timeout");
                        for n in 0..=retries {
                            if n > 0 {
                                tokio::time::sleep(Duration::from_secs(n.into())).await
                            }
                            result = match probe(client, &id, v6, dns_check, budget).await {
                                Ok(v) => v,
                                Err(reason) => unknown(reason),
                            };
                            if !retryable(&result) {
                                break;
                            }
                        }
                        (id, result)
                    }
                })
                .buffer_unordered(self.concurrency)
                .collect()
                .await;
            reports.push(json!({"family":family,"ip":ip,"smtp":smtp,"media":media}));
        }
        json!({"id":self.id,"reports":reports})
    }
}

// UDP connect selects a local route. No packet is sent. Only skip when
// both independent destinations have no route, not for a failed web lookup.
fn no_route(v6: bool) -> bool {
    let (bind, targets) = if v6 {
        ("[::]:0", ["[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"])
    } else {
        ("0.0.0.0:0", ["1.1.1.1:443", "8.8.8.8:443"])
    };
    let Ok(sock) = std::net::UdpSocket::bind(bind) else { return true };
    targets.iter().all(|addr| {
        sock.connect(addr).is_err_and(|e| {
            matches!(
                e.kind(),
                std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::AddrNotAvailable
            )
        })
    })
}

fn exit_address(page: &Page, v6: bool) -> Option<IpAddr> {
    if !page.status.is_success() {
        return None;
    }
    page.body.trim().parse::<IpAddr>().ok().filter(|ip| ip.is_ipv6() == v6 && crate::collect::is_public(*ip))
}

async fn exit_ip(client: &Client, v6: bool, seconds: u64) -> Option<IpAddr> {
    let urls = if v6 {
        ["https://api6.ipify.org", "https://ipv6.icanhazip.com"]
    } else {
        ["https://api.ipify.org", "https://ipv4.icanhazip.com"]
    };
    for url in urls {
        if let Ok(Ok(page)) = timeout(Duration::from_millis(seconds * 500), fetch(client, url, v6)).await {
            if let Some(ip) = exit_address(&page, v6) {
                return Some(ip);
            }
        }
    }
    None
}

// Fixed MX targets only. Connect and close without speaking SMTP.
const MX: [(&str, &str); 5] = [
    ("gmail", "gmail-smtp-in.l.google.com"),
    ("outlook", "outlook-com.olc.protection.outlook.com"),
    ("yahoo", "mta5.am0.yahoodns.net"),
    ("qq", "mx3.qq.com"),
    ("163", "163mx02.mxmail.netease.com"),
];

async fn smtp(v6: bool, seconds: u64, matrix: bool) -> Value {
    if !matrix {
        return smtp_one(MX[0].1, v6, seconds).await.into();
    }
    let states = futures_util::future::join_all(
        MX.map(|(name, host)| async move { (name, smtp_one(host, v6, seconds).await) }),
    )
    .await;
    json!(states.into_iter().collect::<BTreeMap<_, _>>())
}

async fn smtp_one(host: &str, v6: bool, seconds: u64) -> &'static str {
    let attempt = async {
        let addresses = lookup_host((host, 25)).await.ok()?;
        let addr = addresses.into_iter().find(|a| a.is_ipv6() == v6 && crate::collect::is_public(a.ip()))?;
        Some(match TcpStream::connect(addr).await {
            Ok(_) => "connected",
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => "timeout",
            Err(_) => "unreachable",
        })
    };
    match timeout(Duration::from_secs(seconds), attempt).await {
        Ok(Some(state)) => state,
        Err(_) => "timeout",
        _ => "unknown",
    }
}

struct Page {
    body: String,
    region: Option<String>,
    status: StatusCode,
    peer: Option<IpAddr>,
    hint: Option<Value>,
}
type Check<T> = Result<T, &'static str>;

fn retryable(sample: &Value) -> bool {
    sample["status"] == "unknown"
        && matches!(sample["reason"].as_str(), Some("timeout" | "network" | "server"))
}

fn network_error(e: reqwest::Error) -> &'static str {
    use std::error::Error;
    if e.is_timeout() {
        return "timeout";
    }
    let mut cause = e.source();
    while let Some(err) = cause {
        if err.is::<rustls::Error>() {
            return "tls";
        }
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            // The connector can wrap a rustls failure in a second io::Error.
            // Preserve certificate validation; never send the upstream message.
            if io.get_ref().is_some_and(|cause| cause.is::<rustls::Error>())
                || io.to_string().contains("invalid peer certificate")
            {
                return "tls";
            }
            if io.kind() == std::io::ErrorKind::ConnectionRefused {
                return "refused";
            }
        }
        cause = err.source();
    }
    "network"
}

// Recognise the service's own explicit redirects without following them
// across origins, fetching login pages, or mistaking the locale for an IP.
fn redirect_hint(host: &str, url: &reqwest::Url) -> Option<Value> {
    if !secure_target(url) {
        return None;
    }
    match (host, url.host_str()?, url.path().trim_end_matches('/')) {
        ("www.google.com", "consent.google.com", _)
        | ("www.youtube.com", "consent.youtube.com", _)
        | ("www.google.com", "www.google.com", "/sorry/index") => Some(unknown("challenge")),
        ("www.bing.com", "cn.bing.com", "/search") => Some(result("observed", Some("CN".into()))),
        ("claude.ai", "claude.com", "/app-unavailable-in-region")
        | ("www.primevideo.com", "www.primevideo.com", "/servicerestricted")
        | ("www.disneyplus.com", "www.disneyplus.com", "/welcome/unavailable") => {
            Some(result("restricted", None))
        }
        ("music.apple.com", "music.apple.com", _) => path_region(url).map(|r| result("observed", Some(r))),
        _ => None,
    }
}

fn secure_target(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
}

fn path_region(url: &reqwest::Url) -> Option<String> {
    let first = url.path_segments()?.next()?;
    if first.len() != 2 || first.eq_ignore_ascii_case("en") {
        return None;
    }
    country(first)
}

fn allowed_redirect(origin: &str, url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else { return false };
    secure_target(url)
        && (host == origin
            || matches!(
                (origin, host),
                ("www.disneyplus.com", "disneyplus.com")
                    | ("www.primevideo.com", "primevideo.com")
                    | ("www.youtube.com", "youtube.com")
                    | ("www.google.com", "google.com")
                    | ("copilot.microsoft.com", "copilot.com")
            )
            || (origin == "copilot.microsoft.com"
                && host == "www.bing.com"
                && matches!(url.path().trim_end_matches('/'), "/chat" | "/copilot")))
}

fn body_limit(host: &str) -> usize {
    match host {
        "api.ipify.org" | "api6.ipify.org" | "ipv4.icanhazip.com" | "ipv6.icanhazip.com" => 4096,
        "redirector.googlevideo.com" | "cloudflare-dns.com" => 64 * 1024,
        "api.fast.com"
        | "api.bilibili.com"
        | "store.steampowered.com"
        | "zh.wikipedia.org"
        | "uapisfm.tvbanywhere.com.sg" => 1024 * 1024,
        _ => 4 * 1024 * 1024,
    }
}

// Count decoded bytes even when Content-Length is absent or describes gzip.
// A partial HTML page must never establish availability.
async fn read_body(mut response: reqwest::Response, limit: usize, first_line: bool) -> Check<String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        // report_mapping appends a large debug block after the mapping.
        if first_line {
            if let Some(end) = chunk.iter().position(|b| *b == b'\n') {
                if end > limit - bytes.len() {
                    return Err("too_large");
                }
                bytes.extend_from_slice(&chunk[..end]);
                break;
            }
        }
        let n = chunk.len().min(limit - bytes.len());
        bytes.extend_from_slice(&chunk[..n]);
        if n < chunk.len() {
            let prefix = String::from_utf8_lossy(&bytes);
            return Err(if challenge(&prefix) {
                "challenge"
            } else {
                http_failure(response.status()).unwrap_or("too_large")
            });
        }
    }
    String::from_utf8(bytes).map_err(|_| "no_signal")
}

async fn fetch(client: &Client, url: &str, v6: bool) -> Check<Page> {
    let mut url = reqwest::Url::parse(url).map_err(|_| "url")?;
    let host = url.host_str().ok_or("url")?.to_owned();
    let mut visited = Vec::new();
    let mut region = None;
    for _ in 0..=5 {
        url.set_fragment(None);
        if visited.contains(&url) {
            return Err("redirect");
        }
        visited.push(url.clone());
        let response = client
            .get(url.clone())
            .header("accept-language", "en")
            .header("accept", if host == "cloudflare-dns.com" { "application/dns-json" } else { "*/*" })
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        let peer = response.remote_addr().map(|a| a.ip());
        if peer.is_some_and(|ip| ip.is_ipv6() != v6) {
            return Err("no_route");
        }
        // Compare DNS only against the original hostname.
        let peer = peer.filter(|_| url.host_str() == Some(&host));
        let explicit = |v| Page { status, peer, region: None, body: String::new(), hint: Some(v) };
        if status.as_u16() == 451 {
            return Ok(explicit(result("restricted", None)));
        }
        if host == "www.iq.com" {
            for v in response.headers().get_all("set-cookie") {
                if let Some(code) =
                    v.to_str().ok().and_then(|c| c.strip_prefix("mod=")).and_then(|s| s.split(';').next())
                {
                    region = iqiyi_region(code);
                    if status.is_success() {
                        if code == "intl" {
                            return Ok(explicit(observation(Some("intl"))));
                        }
                        if region.is_some() {
                            return Ok(explicit(result("observed", region)));
                        }
                    }
                }
            }
        }
        if status.is_redirection() {
            if host == "api.fast.com" {
                return Err("redirect");
            }
            if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Err("redirect");
            }
            let path = response.headers().get("location").and_then(|s| s.to_str().ok()).ok_or("redirect")?;
            url = url.join(path).map_err(|_| "redirect")?;
            if let Some(hint) = redirect_hint(&host, &url) {
                return Ok(explicit(hint));
            }
            if !allowed_redirect(&host, &url) {
                return Err("redirect");
            }
            if host == "www.spotify.com" || host == "www.netflix.com" {
                region = if host == "www.spotify.com" {
                    url.path_segments()
                        .and_then(|mut p| p.next())
                        .and_then(|s| s.split_once('-'))
                        .and_then(|(code, _)| country(code))
                        .or_else(|| path_region(&url))
                } else {
                    path_region(&url)
                };
            }
            continue;
        }
        if let Some(reason @ ("rate_limited" | "server" | "timeout")) = http_failure(status) {
            return Err(reason);
        }
        let limit = if status.is_success() { body_limit(&host) } else { 64 * 1024 };
        let body =
            read_body(response, limit, status.is_success() && host == "redirector.googlevideo.com").await?;
        if challenge(&body) {
            return Err("challenge");
        }
        return Ok(Page { body, region, status, peer, hint: None });
    }
    Err("redirect")
}

fn iqiyi_region(code: &str) -> Option<String> {
    if code.eq_ignore_ascii_case("ntw") {
        return Some("TW".into());
    }
    country(code)
}

fn country(raw: &str) -> Option<String> {
    let s = raw.trim();
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic())).then(|| s.to_ascii_uppercase())
}
// ISO 3166-1 alpha-3 + alpha-2 pairs for Google's bootstrap metadata.
// Source: lukes/ISO-3166-Countries-with-Regional-Codes, all/all.json.
const ISO: &str = concat!(
    "ABWAW AFGAF AGOAO AIAAI ALAAX ALBAL ANDAD AREAE ARGAR ARMAM ASMAS ATAAQ ATFTF ATGAG AUSAU AUTAT ",
    "AZEAZ BDIBI BELBE BENBJ BESBQ BFABF BGDBD BGRBG BHRBH BHSBS BIHBA BLMBL BLRBY BLZBZ BMUBM BOLBO ",
    "BRABR BRBBB BRNBN BTNBT BVTBV BWABW CAFCF CANCA CCKCC CHECH CHLCL CHNCN CIVCI CMRCM CODCD COGCG ",
    "COKCK COLCO COMKM CPVCV CRICR CUBCU CUWCW CXRCX CYMKY CYPCY CZECZ DEUDE DJIDJ DMADM DNKDK DOMDO ",
    "DZADZ ECUEC EGYEG ERIER ESHEH ESPES ESTEE ETHET FINFI FJIFJ FLKFK FRAFR FROFO FSMFM GABGA GBRGB ",
    "GEOGE GGYGG GHAGH GIBGI GINGN GLPGP GMBGM GNBGW GNQGQ GRCGR GRDGD GRLGL GTMGT GUFGF GUMGU GUYGY ",
    "HKGHK HMDHM HNDHN HRVHR HTIHT HUNHU IDNID IMNIM INDIN IOTIO IRLIE IRNIR IRQIQ ISLIS ISRIL ITAIT ",
    "JAMJM JEYJE JORJO JPNJP KAZKZ KENKE KGZKG KHMKH KIRKI KNAKN KORKR KWTKW LAOLA LBNLB LBRLR LBYLY ",
    "LCALC LIELI LKALK LSOLS LTULT LUXLU LVALV MACMO MAFMF MARMA MCOMC MDAMD MDGMG MDVMV MEXMX MHLMH ",
    "MKDMK MLIML MLTMT MMRMM MNEME MNGMN MNPMP MOZMZ MRTMR MSRMS MTQMQ MUSMU MWIMW MYSMY MYTYT NAMNA ",
    "NCLNC NERNE NFKNF NGANG NICNI NIUNU NLDNL NORNO NPLNP NRUNR NZLNZ OMNOM PAKPK PANPA PCNPN PERPE ",
    "PHLPH PLWPW PNGPG POLPL PRIPR PRKKP PRTPT PRYPY PSEPS PYFPF QATQA REURE ROURO RUSRU RWARW SAUSA ",
    "SDNSD SENSN SGPSG SGSGS SHNSH SJMSJ SLBSB SLESL SLVSV SMRSM SOMSO SPMPM SRBRS SSDSS STPST SURSR ",
    "SVKSK SVNSI SWESE SWZSZ SXMSX SYCSC SYRSY TCATC TCDTD TGOTG THATH TJKTJ TKLTK TKMTM TLSTL TONTO ",
    "TTOTT TUNTN TURTR TUVTV TWNTW TZATZ UGAUG UKRUA UMIUM URYUY USAUS UZBUZ VATVA VCTVC VENVE VGBVG ",
    "VIRVI VNMVN VUTVU WLFWF WSMWS YEMYE ZAFZA ZMBZM ZWEZW ",
);

fn google_region(body: &str) -> Option<String> {
    let code = body.split_once(",2,1,200,\"").and_then(|(_, s)| s.split_once('"')).map(|p| p.0);
    code.filter(|c| c.len() == 3)
        .and_then(|c| ISO.split_ascii_whitespace().find_map(|pair| pair.strip_prefix(c)))
        .and_then(country)
        .or_else(|| field(body, "gl").and_then(country))
}

fn field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    body.split(&format!("\"{key}\"")).skip(1).find_map(|rest| {
        let rest = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        rest.split_once('"').map(|(v, _)| v)
    })
}

fn flag(body: &str, key: &str) -> Option<bool> {
    let mut value = None;
    for part in body.split(&format!("\"{key}\"")).skip(1) {
        let Some(raw) = part.trim_start().strip_prefix(':') else { continue };
        let flag = match raw.trim_start().split([',', '}', ']']).next()?.trim() {
            "true" => true,
            "false" => false,
            _ => continue,
        };
        if value.is_some_and(|v| v != flag) {
            return None;
        }
        value = Some(flag);
    }
    value
}

fn netflix_region(body: &str) -> Option<String> {
    let country_object = body.split_once("\"countryName\"")?.0.rsplit_once('{')?.1;
    field(country_object, "id").and_then(country)
}

fn youtube_mapping(body: &str) -> Value {
    let Some((ip, rest)) = body.lines().next().and_then(|line| line.split_once("=>")) else {
        return unknown("no_signal");
    };
    if ip.trim().parse::<IpAddr>().is_err() {
        return unknown("no_signal");
    }
    observation(rest.split_whitespace().next().filter(|v| v.bytes().any(|b| b.is_ascii_alphabetic())))
}

fn unknown(reason: &str) -> Value {
    json!({"status":"unknown","reason":reason})
}
fn result(status: &str, region: Option<String>) -> Value {
    json!({"status":status,"region":region})
}
fn observation(raw: Option<&str>) -> Value {
    match raw.filter(|s| {
        !s.is_empty() && s.len() <= 48 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    }) {
        Some(v) => json!({"status":"observed","value":v}),
        None => unknown("no_signal"),
    }
}
fn yes_no(value: Option<bool>, region: Option<String>) -> Value {
    match value {
        Some(ok) => result(if ok { "available" } else { "restricted" }, region),
        None => unknown("no_signal"),
    }
}
fn http_failure(status: StatusCode) -> Option<&'static str> {
    match status.as_u16() {
        200..=299 => None,
        300..=399 => Some("redirect"),
        401 | 403 => Some("denied"),
        404 => Some("not_found"),
        408 | 504 => Some("timeout"),
        429 => Some("rate_limited"),
        500..=599 => Some("server"),
        _ => Some("http"),
    }
}

fn challenge(body: &str) -> bool {
    [
        "Just a moment...",
        "challenge-platform",
        "captcha challenge",
        "name=\"js_challenge\"",
        "Please verify you are a human",
        "<title>Security check</title>",
    ]
    .iter()
    .any(|s| body.contains(s))
}

fn restricted(id: &str, body: &str) -> bool {
    if body.contains("unsupported_country") {
        if let Ok(data) = serde_json::from_str::<Value>(body) {
            if [&data["code"], &data["error"]["code"], &data["error"]["type"]]
                .iter()
                .any(|v| **v == "unsupported_country")
            {
                return true;
            }
        }
    }
    // Only use visible, service-specific text, not arbitrary translation strings in scripts.
    let brands: &[&str] = match id {
        "youtube" => &["Premium", "YouTube Premium"],
        "disney" => &["Disney+"],
        _ => return false,
    };
    body.split('<').any(|part| {
        let text = part.split_once('>').map_or(part, |(_, text)| text).trim_start();
        let text = text.strip_prefix("Sorry, ").unwrap_or(text);
        brands
            .iter()
            .find_map(|brand| text.strip_prefix(brand))
            .and_then(|t| t.strip_prefix(" is not available in your "))
            .is_some_and(|t| ["country", "region", "location"].iter().any(|prefix| t.starts_with(prefix)))
    })
}

fn parse(id: &str, page: &Page) -> Value {
    let b = page.body.as_str();
    let data = || serde_json::from_str::<Value>(b).unwrap_or_default();
    if let Some(hint) = &page.hint {
        return hint.clone();
    }
    // Terms of use, fallback translations and marketing copy often contain
    // unrelated US country codes. Only read a service-specific location.
    let region = match id {
        "prime" => field(b, "currentTerritory").and_then(country),
        "youtube" => field(b, "countryCode").or_else(|| field(b, "GL")).and_then(country),
        "tiktok" => b
            .split_once("\"webapp.app-context\"")
            .and_then(|(_, s)| field(s.split('}').next()?, "region"))
            .and_then(country),
        "netflix" => netflix_region(b).or_else(|| page.region.clone()),
        "instagram" => b
            .split_once("\"PolarisSiteData\"")
            .and_then(|(_, s)| field(s.split('}').next()?, "country_code"))
            .and_then(country),
        "google" | "gemini" => google_region(b),
        "bing" => field(b, "Region")
            .or_else(|| b.split_once("Region:\"").and_then(|(_, v)| v.split_once('"').map(|p| p.0)))
            .and_then(country),
        "tvb" => field(b, "country").or_else(|| field(b, "countryCode")).and_then(country),
        "iqiyi" => page.region.clone().or_else(|| field(b, "mod").and_then(iqiyi_region)),
        _ => page.region.clone(),
    };
    if challenge(b) {
        return unknown("challenge");
    }
    if page.status.as_u16() == 451
        || ((page.status.is_success() || page.status.as_u16() == 403) && restricted(id, b))
    {
        return result("restricted", region);
    }
    if let Some(reason) = http_failure(page.status) {
        return unknown(reason);
    }
    match id {
        "youtube_cdn" => youtube_mapping(b),
        "netflix_cdn" => {
            let d = data();
            let city =
                d.pointer("/targets/0/location/city").and_then(Value::as_str).map(|s| s.replace(' ', "-"));
            observation(city.as_deref())
        }
        "steam" => observation(
            data()
                .pointer("/620/data/price_overview/currency")
                .and_then(Value::as_str)
                .filter(|v| v.len() == 3 && v.bytes().all(|b| b.is_ascii_uppercase())),
        ),
        "wikipedia" => {
            let d = data();
            let user = &d["query"]["userinfo"];
            if user.get("blockid").is_some() || user.get("blockedbyid").is_some() {
                return result("restricted", None);
            }
            yes_no(user["rights"].as_array().map(|r| r.iter().any(|s| s == "edit")), None)
        }
        "tvb" => yes_no(data()["allow_in_this_country"].as_bool(), region),
        "instagram" if b.contains("\"is_music_available\"") => yes_no(flag(b, "is_music_available"), region),
        "disney" if b.contains("\"inSupportedLocation\"") => yes_no(flag(b, "inSupportedLocation"), region),
        "youtube"
            if b.contains("Premium") && b.contains("ad-free") && b.contains("\"purchaseButtonOverride\"") =>
        {
            result("available", region)
        }
        "google" | "bing" | "apple" | "iqiyi" | "prime" | "tiktok" if region.is_some() => {
            result("observed", region)
        }
        "chatgpt" | "claude" | "copilot" | "gemini" | "reddit" | "spotify" | "disney" | "tiktok"
        | "netflix" | "youtube" | "instagram" | "prime" | "apple" => {
            // A branded landing page is evidence of web reachability only.
            let title = b
                .split_once("<title")
                .and_then(|(_, s)| s.split_once('>'))
                .and_then(|(_, s)| s.split_once("</title>"))
                .map(|(s, _)| s.to_ascii_lowercase());
            let brand = match id {
                "prime" => "prime video",
                "apple" => "apple music",
                _ => id,
            };
            if title.is_some_and(|t| t.contains(brand)) {
                result("reachable", region)
            } else {
                unknown("no_signal")
            }
        }
        _ => unknown("no_signal"),
    }
}

// Address equality is a useful hint only. Different responses are common
// for geo-distributed CDNs and must never by themselves imply DNS unlocking.
fn dns_evidence(peer: IpAddr, answer: &Value) -> Option<&'static str> {
    if answer["Status"] != 0 {
        return None;
    }
    let records = answer["Answer"].as_array()?;
    let mut public = false;
    for row in records {
        if row["type"] != if peer.is_ipv4() { 1 } else { 28 } {
            continue;
        }
        let Some(addr) = row["data"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) else { continue };
        if addr.is_ipv4() != peer.is_ipv4() || !crate::collect::is_public(addr) {
            continue;
        }
        public = true;
        if peer == addr {
            return Some("consistent");
        }
    }
    if public && !crate::collect::is_public(peer) {
        Some("local_override")
    } else {
        None
    }
}
async fn compare_dns(client: &Client, site: &str, peer: IpAddr) -> Option<&'static str> {
    let url = reqwest::Url::parse(site).ok()?;
    let kind = if peer.is_ipv4() { "A" } else { "AAAA" };
    let endpoint = format!("https://cloudflare-dns.com/dns-query?name={}&type={kind}", url.host_str()?);
    let p = fetch(client, &endpoint, peer.is_ipv6()).await.ok()?;
    if !p.status.is_success() {
        return None;
    }
    dns_evidence(peer, &serde_json::from_str(&p.body).ok()?)
}
// Read the public Fast client configuration without executing the script.
// Only a same-origin app bundle and the fixed metadata API are requested.
// Never fetch the speed-test payloads or report query strings.
fn fast_script(html: &str) -> Option<String> {
    html.split("<script").skip(1).find_map(|tag| {
        let src = tag.split_once('>')?.0.split_once("src=")?.1;
        let quote = src.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let raw = src[1..].split_once(quote)?.0;
        let path = raw.strip_prefix("https://fast.com/").unwrap_or(raw);
        let file = path.strip_prefix('/').unwrap_or(path);
        (file.starts_with("app-")
            && file.ends_with(".js")
            && file.len() <= 100
            && file.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c)))
        .then(|| format!("https://fast.com/{file}"))
    })
}

fn fast_parameter(script: &str) -> Option<&str> {
    script.match_indices("token").find_map(|(i, key)| {
        let before = script[..i].chars().next_back()?;
        if !matches!(before, '{' | ',' | '"' | '\'' | ' ' | '\n') {
            return None;
        }
        let rest = script[i + key.len()..]
            .trim_start_matches(['"', '\''])
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let param = rest[1..].split_once(quote)?.0;
        ((16..=256).contains(&param.len())
            && param.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=_-".contains(&c)))
        .then_some(param)
    })
}

async fn fast_metadata(client: &Client, api: &str, v6: bool) -> Check<Page> {
    let home = fetch(client, "https://fast.com/", v6).await?;
    if let Some(reason) = http_failure(home.status) {
        return Err(reason);
    }
    let asset = fast_script(&home.body).ok_or("no_signal")?;
    let js = fetch(client, &asset, v6).await?;
    if let Some(reason) = http_failure(js.status) {
        return Err(reason);
    }
    let param = fast_parameter(&js.body).ok_or("no_signal")?;
    let url = reqwest::Url::parse_with_params(api, [("https", "true"), ("token", param), ("urlCount", "1")])
        .map_err(|_| "url")?;
    fetch(client, url.as_str(), v6).await
}

fn bili_area(d: &Value) -> Check<bool> {
    match d["code"].as_i64() {
        Some(0) if d["result"]["code"] == 0 && d["result"]["is_preview"] != 1 => Ok(true),
        Some(-10403)
            if d["message"].as_str().is_some_and(|s| {
                s.contains("所在地区") || s.contains("所在地區") || s.contains("your region")
            }) =>
        {
            Ok(false)
        }
        Some(-412 | -352) => Err("challenge"),
        _ => Err("no_signal"),
    }
}

async fn probe(client: &Client, id: &str, v6: bool, dns_check: bool, budget: u64) -> Check<Value> {
    let (_, url) = SITES.iter().find(|(key, _)| *key == id).ok_or("invalid")?;
    let check = async {
        let page = if id == "netflix_cdn" {
            fast_metadata(client, url, v6).await?
        } else {
            fetch(client, url, v6).await?
        };
        let peer = page.peer;
        classify(client, id, page, v6).await.map(|sample| (peer, sample))
    };
    // A slow optional resolver must not turn a good result into a timeout.
    let (peer, mut sample) = timeout(Duration::from_secs(budget), check).await.map_err(|_| "timeout")??;
    if dns_check && sample["status"] != "unknown" {
        if let Some(peer) = peer {
            if let Ok(Some(hint)) = timeout(Duration::from_secs(2), compare_dns(client, url, peer)).await {
                sample["dns"] = hint.into();
            }
        }
    }
    Ok(sample)
}

async fn classify(client: &Client, id: &str, page: Page, v6: bool) -> Check<Value> {
    if !page.status.is_success() || page.hint.is_some() || challenge(&page.body) {
        return Ok(parse(id, &page));
    }
    if id == "bilibili" {
        let hk = fetch(
            client,
            "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&ep_id=183799&qn=0",
            v6,
        )
        .await?;
        if let Some(reason) = http_failure(hk.status) {
            return Err(reason);
        }
        let tw = fetch(
            client,
            "https://api.bilibili.com/pgc/player/web/playurl?avid=50762638&cid=100279344&ep_id=268176&qn=0",
            v6,
        )
        .await?;
        let mut areas = BTreeMap::new();
        for (area, p) in [("CN", page), ("HKMOTW", hk), ("TW", tw)] {
            if let Some(reason) = http_failure(p.status) {
                return Err(reason);
            }
            let d: Value = serde_json::from_str(&p.body).map_err(|_| "no_signal")?;
            let allowed = bili_area(&d)?;
            areas.insert(area, allowed);
        }
        return Ok(json!({"status":"observed","areas":areas}));
    }
    if id == "netflix" {
        let second = fetch(client, "https://www.netflix.com/title/70143836", v6).await?;
        if !second.status.is_success() && second.status.as_u16() != 404 {
            return Ok(parse(id, &second));
        }
        let title = |p: &Page| {
            p.status.is_success()
                && p.body.contains("og:title")
                && p.body.contains("Netflix")
                && !p.body.contains("Oh no!")
        };
        if title(&page) && title(&second) {
            return Ok(result("catalog", netflix_region(&page.body).or(page.region)));
        }
        if title(&page) && (second.status.as_u16() == 404 || second.body.contains("Oh no!")) {
            return Ok(result("partial", netflix_region(&page.body).or(page.region)));
        }
    }
    Ok(parse(id, &page))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn page(body: &str) -> Page {
        Page { body: body.to_owned(), status: StatusCode::OK, peer: None, hint: None, region: None }
    }

    // Real HTTP framing and decompression on loopback, no third-party network.
    async fn fixture(status: u16, headers: &str, bytes: &[u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut reply = format!(
            "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .into_bytes();
        reply.extend_from_slice(bytes);
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 2048];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(&reply).await.unwrap();
        });
        format!("http://{addr}/")
    }

    fn test_client() -> Client {
        Client::builder()
            .no_proxy()
            .gzip(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn budgets_apply_after_decompression() {
        // gzip of 4097 ASCII x bytes
        let gzip = [
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 237, 193, 1, 13, 0, 0, 0, 194, 160, 218, 143, 111, 15, 7, 20,
            0, 0, 0, 112, 111, 210, 244, 129, 96, 1, 16, 0, 0,
        ];
        let client = test_client();
        for limit in [4096, 4097] {
            let url = fixture(200, "Content-Encoding: gzip\r\n", &gzip).await;
            let response = client.get(url).send().await.unwrap();
            let body = read_body(response, limit, false).await;
            if limit == 4096 {
                assert_eq!(body.unwrap_err(), "too_large");
            } else {
                assert_eq!(body.unwrap(), "x".repeat(4097));
            }
        }
        let large = vec![b'x'; 1024 * 1024 + 1];
        let url = fixture(200, "", &large).await;
        assert_eq!(fetch(&client, &url, false).await.unwrap().body.len(), large.len());
        let url = fixture(403, "", &large).await;
        assert_eq!(fetch(&client, &url, false).await.err(), Some("denied"));
    }

    #[tokio::test]
    async fn family_and_challenge_checked_before_platform_rules() {
        let client = test_client();
        let url = fixture(200, "", b"ok").await;
        assert_eq!(fetch(&client, &url, true).await.err(), Some("no_route"));
        let url = fixture(403, "", b"Just a moment...").await;
        assert_eq!(fetch(&client, &url, false).await.err(), Some("challenge"));
        for id in ["netflix", "bilibili"] {
            let p = page("Just a moment... Netflix og:title");
            assert_eq!(classify(&client, id, p, false).await.unwrap(), unknown("challenge"));
        }
    }

    #[test]
    fn redirects_are_scoped_to_the_service() {
        let allowed = |url| allowed_redirect("copilot.microsoft.com", &reqwest::Url::parse(url).unwrap());
        assert!(allowed("https://www.bing.com/chat?x=1"));
        for url in [
            "http://www.bing.com/chat",
            "https://www.bing.com:8443/chat",
            "https://www.bing.com/login",
            "https://www.bing.com.example.org/chat",
            "https://user@www.bing.com/chat",
        ] {
            assert!(!allowed(url));
        }
        let apple = |url| redirect_hint("music.apple.com", &reqwest::Url::parse(url).unwrap());
        assert_eq!(apple("https://music.apple.com/jp/browse").unwrap()["region"], "JP");
        assert!(apple("https://music.apple.com/en-US/browse").is_none());
    }

    #[test]
    fn transient_errors_and_region_evidence() {
        for (code, reason, retry) in [
            (403, "denied", false),
            (408, "timeout", true),
            (429, "rate_limited", false),
            (503, "server", true),
            (504, "timeout", true),
        ] {
            let mut p = page("<title>Disney+</title>");
            p.status = StatusCode::from_u16(code).unwrap();
            let sample = parse("disney", &p);
            assert_eq!(sample, unknown(reason));
            assert_eq!(retryable(&sample), retry);
        }
        let p = page(r#"<script>{"unsupported_country":"not available in your region"}</script>"#);
        assert_eq!(parse("disney", &p), unknown("no_signal"));
        let mut p = page(r#"{"error":{"code":"unsupported_country"}}"#);
        p.status = StatusCode::FORBIDDEN;
        assert_eq!(parse("chatgpt", &p), result("restricted", None));
    }

    #[test]
    fn service_metadata_and_no_false_unlocks() {
        assert_eq!(
            fast_script(r#"<script src="/app-a123.js"></script>"#).as_deref(),
            Some("https://fast.com/app-a123.js")
        );
        assert!(fast_script(r#"<script src="https://other.example/app-a123.js"></script>"#).is_none());
        assert!(fast_script(r#"<script src="/app-x/../x.js"></script>"#).is_none());
        assert_eq!(fast_parameter(r#"{token:"test123456789012"}"#), Some("test123456789012"));
        assert!(fast_parameter(r#"{token:"test123456789012&other=1"}"#).is_none());
        assert_eq!(bili_area(&json!({"code":-10403,"message":"抱歉您所在地区不可观看！"})), Ok(false));
        assert_eq!(bili_area(&json!({"code":-10403,"message":"会员专享"})), Err("no_signal"));
        assert_eq!(bili_area(&json!({"code":0,"result":{"code":0,"is_preview":0}})), Ok(true));
        assert_eq!(bili_area(&json!({"code":0,"result":{"code":0,"is_preview":1}})), Err("no_signal"));
        assert_eq!(netflix_region(r#"{"id":"JP","countryName":"Japan"}"#).as_deref(), Some("JP"));
        assert_eq!(ISO.split_ascii_whitespace().count(), 249);
        let check = |id: &str, b: &str| parse(id, &page(b));
        assert_eq!(check("google", r#",2,1,200,"NZL",null"#)["region"], "NZ");
        assert_eq!(check("gemini", r#"<title>Google Gemini</title>,2,1,200,"GBR","#)["region"], "GB");
        assert_eq!(
            check("tiktok", r#"{"region":"ttp2","webapp.app-context":{"region":"SG"}}"#)["region"],
            "SG"
        );
        assert_eq!(check("tvb", r#"{"country":"HK","allow_in_this_country":false}"#)["region"], "HK");
        assert_eq!(check("disney", r#"{"inSupportedLocation": true}"#)["status"], "available");
        assert_eq!(
            check("disney", r#"[{"inSupportedLocation":true},{"inSupportedLocation":false}]"#),
            unknown("no_signal")
        );
        assert_eq!(
            check("reddit", r#"<title>Reddit</title><input name="js_challenge">"#),
            unknown("challenge")
        );
        assert_eq!(
            check("instagram", r#"<title>Instagram</title>["PolarisSiteData",[],{"country_code":"US"}]"#),
            result("reachable", Some("US".into()))
        );
        assert_eq!(check("youtube", "<title>YouTube Premium</title>ad-free")["status"], "reachable");
        assert_eq!(check("wikipedia", r#"{"query":{"userinfo":{"blockedbyid":5}}}"#)["status"], "restricted");
        assert_eq!(check("bing", r#"Region:"DE""#)["region"], "DE");
        assert_eq!(
            check("steam", r#"{"620":{"data":{"price_overview":{"currency":"bad"}}}}"#),
            unknown("no_signal")
        );
        for (id, title) in [
            ("copilot", "Microsoft Copilot | Sign in"),
            ("chatgpt", "ChatGPT"),
            ("claude", "Claude"),
            ("spotify", "Spotify"),
            ("apple", "Apple Music"),
            ("prime", "Prime Video"),
        ] {
            assert_eq!(check(id, &format!("<title>{title}</title>"))["status"], "reachable");
        }
    }

    #[tokio::test]
    async fn mapping_ignores_trailing_debug_data() {
        let url = fixture(200, "", b"2001:db8::1 => lax17s65\nDebug Info: abcdefghijklmnopqrstuvwxyz").await;
        let resp = test_client().get(url).send().await.unwrap();
        let body = read_body(resp, 30, true).await.unwrap();
        assert_eq!(youtube_mapping(&body), observation(Some("lax17s65")));
    }

    #[test]
    fn compare_only_conclusive_dns_evidence() {
        let dns = json!({"Status":0,"Answer":[{"type":5,"data":"edge.example.org"},{"type":1,"data":"203.0.113.4"}]});
        let hint = |s: &str| dns_evidence(s.parse().unwrap(), &dns);
        assert_eq!(hint("203.0.113.4"), Some("consistent"));
        assert_eq!(hint("203.0.113.5"), None);
        assert_eq!(hint("198.18.0.3"), Some("local_override"));
        assert_eq!(hint("2001:db8::10"), None);
        assert_eq!(dns_evidence("10.0.0.1".parse().unwrap(), &json!({"Status":2})), None);
    }

    #[test]
    fn explicit_prime_redirect_and_iqiyi_market() {
        let hint = |url| redirect_hint("www.primevideo.com", &reqwest::Url::parse(url).unwrap());
        assert_eq!(hint("https://www.primevideo.com/servicerestricted/"), Some(result("restricted", None)));
        assert!(hint("https://example.org/servicerestricted").is_none());
        assert!(hint("https://www.primevideo.com/?next=/servicerestricted").is_none());
        assert_eq!(parse("iqiyi", &page(r#"{"mod":"ntw"}"#)), result("observed", Some("TW".into())));
        assert_eq!(iqiyi_region("intl"), None);
        assert_eq!(iqiyi_region("hk").as_deref(), Some("HK"));
    }

    #[test]
    fn country_and_redirect_scope() {
        let hint = |site, url| redirect_hint(site, &reqwest::Url::parse(url).unwrap());
        assert_eq!(
            hint("claude.ai", "https://claude.com/app-unavailable-in-region").unwrap()["status"],
            "restricted"
        );
        assert!(hint("claude.ai", "https://example.org/app-unavailable-in-region").is_none());
        assert_eq!(hint("music.apple.com", "https://music.apple.com/cn/").unwrap()["region"], "CN");
        assert_eq!(hint("www.bing.com", "https://cn.bing.com/search?q=weather").unwrap()["region"], "CN");
        let p = page(r#"Sorry, Disney+ is not available in your region. {"countryCode":"US"}"#);
        assert_eq!(parse("disney", &p), result("restricted", None));
        assert_eq!(parse("prime", &page(r#"{"countryCode":"US","currentTerritory":"JP"}"#))["region"], "JP");
        assert_eq!(
            parse("netflix_cdn", &page(r#"{"targets":[{"location":{"city":"New York"}}]}"#))["value"],
            "New-York"
        );
        assert_eq!(parse("reddit", &page("<title>Security check</title> reddit"))["status"], "unknown");
        assert_eq!(parse("instagram", &page(r#"{"is_music_available":false}"#))["status"], "restricted");
    }

    #[test]
    fn exit_addresses_must_match_family_and_be_public() {
        assert_eq!(exit_address(&page("203.0.113.11\n"), false), Some("203.0.113.11".parse().unwrap()));
        assert_eq!(exit_address(&page("10.0.0.1"), false), None);
        assert_eq!(exit_address(&page("203.0.113.11"), true), None);
        assert_eq!(exit_address(&page("2001:db8::1"), false), None);
        assert_eq!(exit_address(&page("<html>redirect</html>"), true), None);
    }

    #[test]
    fn bounded_jobs_only() {
        let mut job = json!({"id":1,"families":[4,6],"media":["youtube"],"quality":false,"smtp":false,"concurrency":3,"timeout":10,"retries":2});
        assert!(Job::parse(job.clone()).is_some());
        job["smtp_matrix"] = true.into();
        assert!(Job::parse(job.clone()).is_none());
        job["quality"] = true.into();
        job["smtp"] = true.into();
        assert!(Job::parse(job.clone()).unwrap().smtp_matrix);
        job["media"] = json!(["http://localhost/"]);
        assert!(Job::parse(job).is_none());
    }
    #[test]
    fn evidence_and_failures() {
        let check = |id, b: &str| {
            parse(id, &Page { body: b.into(), status: StatusCode::OK, region: None, peer: None, hint: None })
        };
        assert_eq!(check("chatgpt", "<title>ChatGPT</title>")["status"], "reachable");
        assert_eq!(
            check("youtube", r#"Premium ad-free "purchaseButtonOverride":{},"countryCode": "jp""#)["region"],
            "JP"
        );
        assert_eq!(check("youtube", "Premium is not available in your country")["status"], "restricted");
        assert_eq!(check("tvb", "{}")["status"], "unknown");
        assert_eq!(
            check("steam", r#"{"620":{"data":{"price_overview":{"currency":"USD"}}}}"#)["value"],
            "USD"
        );
        assert_eq!(
            check("wikipedia", r#"{"query":{"userinfo":{"rights":["edit"],"blockid":12}}}"#)["status"],
            "restricted"
        );
        assert_eq!(check("youtube_cdn", "1.2.3.4 => nrt-abc")["value"], "nrt-abc");
        assert_eq!(check("youtube_cdn", "1.2.3.4 => 1.2.3.4")["status"], "unknown");
    }
}
