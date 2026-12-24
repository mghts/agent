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
    dns_check: bool,
    concurrency: usize,
    timeout: u64,
    retries: u8,
}

const SITES: &[(&str, &str)] = &[
    ("netflix", "https://www.netflix.com/title/81280792"),
    ("netflix_cdn", "https://api.fast.com/netflix/speedtest/v2?https=true&urlCount=1"),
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
            let smtp = if self.smtp { Some(smtp(v6, self.timeout).await) } else { None };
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
                            result = match probe(client, &id, dns_check, budget).await {
                                Ok(v) => v,
                                Err(reason) => unknown(reason),
                            };
                            if !matches!(result["reason"].as_str(), Some("timeout" | "network" | "server")) {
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
        if let Ok(Ok(page)) = timeout(Duration::from_millis(seconds * 500), fetch(client, url)).await {
            if let Some(ip) = exit_address(&page, v6) {
                return Some(ip);
            }
        }
    }
    None
}

// Just a handshake to a fixed MX. Never speak SMTP or infer filtering from a timeout.
async fn smtp(v6: bool, seconds: u64) -> &'static str {
    let attempt = async {
        let addresses = lookup_host(("gmail-smtp-in.l.google.com", 25)).await.ok()?;
        let addr = addresses.into_iter().find(|a| a.is_ipv6() == v6 && crate::collect::is_public(a.ip()))?;
        Some(TcpStream::connect(addr).await.is_ok())
    };
    match timeout(Duration::from_secs(seconds), attempt).await {
        Ok(Some(true)) => "connected",
        Ok(Some(false)) => "unreachable",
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
    if url.scheme() != "https" || url.port_or_known_default() != Some(443) {
        return None;
    }
    match (host, url.host_str()?, url.path().trim_end_matches('/')) {
        ("www.bing.com", "cn.bing.com", "/search") => Some(result("observed", Some("CN".into()))),
        ("claude.ai", "claude.com", "/app-unavailable-in-region")
        | ("www.disneyplus.com", "www.disneyplus.com", "/welcome/unavailable") => {
            Some(result("restricted", None))
        }
        ("music.apple.com", "music.apple.com", path) => {
            country(path.strip_prefix('/')?).map(|r| result("observed", Some(r)))
        }
        _ => None,
    }
}

async fn fetch(client: &Client, url: &str) -> Check<Page> {
    let mut url = reqwest::Url::parse(url).map_err(|_| "url")?;
    let host = url.host_str().ok_or("url")?.to_owned();
    let mut region = None;
    for _ in 0..4 {
        let mut response = client
            .get(url.clone())
            .header("accept-language", "en")
            .header("accept", if host == "cloudflare-dns.com" { "application/dns-json" } else { "*/*" })
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        let peer = response.remote_addr().map(|a| a.ip());
        let explicit = |v| Page { status, peer, region: None, body: String::new(), hint: Some(v) };
        if host == "www.iq.com" {
            for v in response.headers().get_all("set-cookie") {
                if let Some(code) =
                    v.to_str().ok().and_then(|c| c.strip_prefix("mod=")).and_then(|s| s.split(';').next())
                {
                    if status.is_success() && code == "intl" {
                        return Ok(explicit(observation(Some("intl"))));
                    }
                    region = country(code)
                }
            }
        }
        if status.is_redirection() {
            let path = response.headers().get("location").and_then(|s| s.to_str().ok()).ok_or("redirect")?;
            url = url.join(path).map_err(|_| "redirect")?;
            if let Some(hint) = redirect_hint(&host, &url) {
                return Ok(explicit(hint));
            }
            if url.host_str() != Some(&host)
                || url.scheme() != "https"
                || url.port_or_known_default() != Some(443)
            {
                return Err("redirect");
            }
            if host == "music.apple.com" || host == "www.spotify.com" || host == "www.netflix.com" {
                region = url.path_segments().and_then(|mut p| p.next()).and_then(country);
            }
            continue;
        }
        if status.as_u16() == 429 {
            return Err("rate_limited");
        }
        if status.is_server_error() {
            return Err("server");
        }
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|_| "network")? {
            if bytes.len() + chunk.len() > 1024 * 1024 {
                return Err("too_large");
            }
            bytes.extend_from_slice(&chunk);
        }
        let body = String::from_utf8_lossy(&bytes).into_owned();
        if host == "www.primevideo.com" && url.path().trim_end_matches('/') == "/servicerestricted" {
            return Ok(explicit(result("restricted", field(&body, "currentTerritory").and_then(country))));
        }
        return Ok(Page { body, region, status, peer, hint: None });
    }
    Err("redirect")
}

fn country(raw: &str) -> Option<String> {
    let s = raw.split([';', '-', '_']).next()?;
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic())).then(|| s.to_ascii_uppercase())
}
fn field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = body.split_once(&format!("\"{key}\""))?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
    rest.split_once('"').map(|(v, _)| v)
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
        "tiktok" => field(b, "region").and_then(country),
        "google" => field(b, "gl").and_then(country),
        "bing" => field(b, "Region")
            .or_else(|| b.split_once("Region:\"").and_then(|(_, v)| v.split_once('"').map(|p| p.0)))
            .and_then(country),
        "tvb" => field(b, "countryCode").and_then(country),
        "iqiyi" => page.region.clone().or_else(|| field(b, "mod").and_then(country)),
        _ => page.region.clone(),
    };
    if b.contains("Just a moment...") || b.contains("challenge-platform") || b.contains("captcha challenge") {
        return unknown("challenge");
    }
    if page.status.as_u16() == 451
        || b.contains("unsupported_country")
        || b.contains("not available in your country")
        || b.contains("not available in your region")
        || b.contains("not available in your location")
    {
        return result("restricted", region);
    }
    if !page.status.is_success() {
        return unknown(match page.status.as_u16() {
            403 => "denied",
            404 => "not_found",
            _ => "http",
        });
    }
    match id {
        "youtube_cdn" => observation(b.split_once("=>").and_then(|(_, s)| s.split_whitespace().next())),
        "netflix_cdn" => {
            let d = data();
            let city =
                d.pointer("/targets/0/location/city").and_then(Value::as_str).map(|s| s.replace(' ', "-"));
            observation(city.as_deref())
        }
        "steam" => observation(data().pointer("/620/data/price_overview/currency").and_then(Value::as_str)),
        "wikipedia" => {
            let d = data();
            let user = &d["query"]["userinfo"];
            yes_no(
                user["rights"]
                    .as_array()
                    .map(|r| r.iter().any(|s| s == "edit") && user.get("blockid").is_none()),
                None,
            )
        }
        "tvb" => yes_no(data()["allow_in_this_country"].as_bool(), region),
        "instagram" => yes_no(
            data()["is_music_available"].as_bool().or_else(|| {
                if b.contains("\"is_music_available\":true") {
                    Some(true)
                } else if b.contains("\"is_music_available\":false") {
                    Some(false)
                } else {
                    None
                }
            }),
            region,
        ),
        "disney" if b.contains("\"inSupportedLocation\":true") => result("available", region),
        "disney" if b.contains("\"inSupportedLocation\":false") => result("restricted", region),
        "youtube" if b.contains("ad-free") && b.contains("Premium") => result("available", region),
        "google" | "bing" | "apple" | "iqiyi" | "prime" | "tiktok" if region.is_some() => {
            result("observed", region)
        }
        "chatgpt" | "claude" | "copilot" | "gemini" | "reddit" | "spotify" | "disney" | "tiktok"
        | "netflix" => {
            // A branded landing page is evidence of web reachability only.
            let title = b
                .split_once("<title")
                .and_then(|(_, s)| s.split_once('>'))
                .and_then(|(_, s)| s.split_once("</title>"))
                .map(|(s, _)| s.to_ascii_lowercase());
            if title.is_some_and(|t| t.contains(id)) {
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
    let p = fetch(client, &endpoint).await.ok()?;
    if !p.status.is_success() {
        return None;
    }
    dns_evidence(peer, &serde_json::from_str(&p.body).ok()?)
}
async fn probe(client: &Client, id: &str, dns_check: bool, budget: u64) -> Check<Value> {
    let (_, url) = SITES.iter().find(|(key, _)| *key == id).ok_or("invalid")?;
    let check = async {
        let page = fetch(client, url).await?;
        let peer = page.peer;
        classify(client, id, page).await.map(|sample| (peer, sample))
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

async fn classify(client: &Client, id: &str, page: Page) -> Check<Value> {
    if id == "bilibili" {
        let hk = fetch(
            client,
            "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&ep_id=183799&qn=0",
        )
        .await?;
        let tw = fetch(
            client,
            "https://api.bilibili.com/pgc/player/web/playurl?avid=50762638&cid=100279344&ep_id=268176&qn=0",
        )
        .await?;
        let mut areas = BTreeMap::new();
        for (area, p) in [("CN", page), ("HKMOTW", hk), ("TW", tw)] {
            if !p.status.is_success() {
                return Err("http");
            }
            let d: Value = serde_json::from_str(&p.body).map_err(|_| "no_signal")?;
            let allowed = match d["code"].as_i64() {
                Some(0) => true,
                Some(-10403) => false,
                _ => return Err("no_signal"),
            };
            areas.insert(area, allowed);
        }
        return Ok(json!({"status":"observed","areas":areas}));
    }
    if id == "netflix" && page.status.is_success() {
        let second = fetch(client, "https://www.netflix.com/title/70143836").await?;
        let title = |p: &Page| {
            p.status.is_success()
                && p.body.contains("og:title")
                && p.body.contains("Netflix")
                && !p.body.contains("Oh no!")
        };
        if title(&page) && title(&second) {
            return Ok(result("catalog", page.region));
        }
        if title(&page) && (second.status.as_u16() == 404 || second.body.contains("Oh no!")) {
            return Ok(result("partial", page.region));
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
        job["media"] = json!(["http://localhost/"]);
        assert!(Job::parse(job).is_none());
    }
    #[test]
    fn evidence_and_failures() {
        let check = |id, b: &str| {
            parse(id, &Page { body: b.into(), status: StatusCode::OK, region: None, peer: None, hint: None })
        };
        assert_eq!(check("chatgpt", "<title>ChatGPT</title>")["status"], "reachable");
        assert_eq!(check("youtube", r#"Premium ad-free "countryCode": "jp""#)["region"], "JP");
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
