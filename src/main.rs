mod sign;

use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const API_UA: &str = sign::USER_AGENT;
const MOBILE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
const MS_TOKEN_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-";
const MAX_SEARCH_LIMIT: usize = 30;
const MAX_COMMENT_LIMIT: usize = 50;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_u64() -> u64 {
    let mut x = now_ms() ^ (std::process::id() as u64) << 32;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    if x == 0 {
        0x9e3779b97f4a7c15
    } else {
        x
    }
}

fn random_token(len: usize) -> String {
    let mut out = String::with_capacity(len + 2);
    for _ in 0..len {
        out.push(MS_TOKEN_ALPHABET[(random_u64() % MS_TOKEN_ALPHABET.len() as u64) as usize] as char);
    }
    out.push_str("==");
    out
}

fn random_digits(len: usize) -> String {
    let mut out = String::with_capacity(len);
    out.push('7');
    for _ in 1..len {
        out.push((b'0' + (random_u64() % 10) as u8 as u8) as char);
    }
    out
}

fn as_u64(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_i64().map(|n| n.max(0) as u64))
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(0)
}

fn as_str(v: &Value) -> String {
    v.as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| v.to_string().trim_matches('"').to_string())
}

fn clip(s: &str, n: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(n).collect()
}

fn retry_delay_ms(attempt: usize, base: u64) -> u64 {
    (base << attempt.min(4)) + (random_u64() % base)
}

fn query_matches(text: &str, query: &str) -> bool {
    let t = text.to_lowercase();
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return false;
    }
    t.contains(&q)
        || q.split_whitespace()
            .filter(|part| part.chars().count() >= 2)
            .any(|part| t.contains(part))
}

fn digits_after(s: &str, marker: &str) -> Option<String> {
    let start = s.find(marker)? + marker.len();
    let digits: String = s[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    if (15..=25).contains(&digits.len()) {
        Some(digits)
    } else {
        None
    }
}

fn extract_video_id(input: &str) -> Option<String> {
    let s = input.trim().trim_matches(|c| c == '"' || c == '\'');
    if (15..=25).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit()) {
        return Some(s.to_string());
    }
    for marker in ["/share/video/", "/share/note/", "/video/", "/note/", "modal_id="] {
        if let Some(id) = digits_after(s, marker) {
            return Some(id);
        }
    }
    None
}

fn extract_douyin_video_ids(html: &str) -> Vec<String> {
    let text = html
        .replace("\\u002F", "/")
        .replace("\\/", "/")
        .replace("douyin.com%2Fvideo%2F", "douyin.com/video/")
        .replace("douyin.com%2Fnote%2F", "douyin.com/note/");
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for marker in ["douyin.com/video/", "douyin.com/note/"] {
        let mut rest = text.as_str();
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            let id: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if (15..=25).contains(&id.len()) && seen.insert(id.clone()) {
                ids.push(id);
            }
            rest = after;
        }
    }
    ids
}

fn hex_lower(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{:02x}", b)).collect() }

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .ok()
}

fn is_waf_challenge(html: &str) -> bool {
    html.contains("_wafchallengeid") && html.contains("s256")
}

fn is_captcha_page(html: &str) -> bool {
    html.contains("TTGCaptcha") || html.contains("captcha/index.js")
}

/// Solve Douyin's short-lived `_wafchallengeid` SHA-256 proof-of-work.
fn solve_waf(html: &str) -> Option<String> {
    let cs = html.split(",cs=\"").nth(1)?.split('"').next()?;
    let raw = b64_decode(cs)?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    let a = v.pointer("/v/a")?.as_str()?;
    let b = v.pointer("/v/b")?.to_string();
    let c = v.pointer("/v/c")?.as_str()?;
    let s = v.get("s")?.as_str()?;
    let prefix = b64_decode(a)?;
    let target_bytes = b64_decode(c)?;
    let target = hex_lower(&target_bytes);
    let i = (0..1_000_000u32).find(|i| {
        let mut h = Sha256::new();
        h.update(&prefix);
        h.update(i.to_string().as_bytes());
        hex_lower(&h.finalize()) == target
    })?;
    let d = base64::engine::general_purpose::STANDARD.encode(i.to_string());
    let json = format!(r#"{{"v":{{"a":"{a}","b":{b},"c":"{c}"}},"s":"{s}","d":"{d}"}}"#);
    Some(base64::engine::general_purpose::STANDARD.encode(json))
}

fn base_params() -> Vec<(String, String)> {
    let pairs = [
        ("device_platform", "webapp"), ("aid", "6383"), ("channel", "channel_pc_web"),
        ("pc_client_type", "1"), ("version_code", "290100"), ("version_name", "29.1.0"),
        ("cookie_enabled", "true"), ("screen_width", "1920"), ("screen_height", "1080"),
        ("browser_language", "zh-CN"), ("browser_platform", "Win32"), ("browser_name", "Chrome"),
        ("browser_version", "130.0.0.0"), ("browser_online", "true"), ("engine_name", "Blink"),
        ("engine_version", "130.0.0.0"), ("os_name", "Windows"), ("os_version", "10"),
        ("cpu_core_num", "12"), ("device_memory", "8"), ("platform", "PC"), ("downlink", "10"),
        ("effective_type", "4g"), ("round_trip_time", "0"), ("update_version_code", "170400"),
    ];
    pairs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[derive(Clone, Debug)]
struct VideoMeta {
    aweme_id: String,
    desc: String,
    author: String,
    digg_count: u64,
    comment_count: u64,
    create_time: u64,
}

impl VideoMeta {
    fn to_json(&self) -> Value {
        json!({
            "aweme_id": self.aweme_id, "title": self.desc, "desc": self.desc,
            "author": self.author, "digg_count": self.digg_count,
            "comment_count": self.comment_count,
            "share_url": format!("https://www.douyin.com/video/{}", self.aweme_id),
            "create_time": self.create_time
        })
    }
}

struct SearchFallback {
    videos: Vec<VideoMeta>,
    filtered_empty: bool,
    source: &'static str,
    note: Option<String>,
}

struct App {
    agent: ureq::Agent,
    jar: Vec<(String, String)>,
    ttwid: Option<String>,
    webid: String,
    ms_token: String,
    last_request: Option<std::time::Instant>,
    cookie_supplied: bool,
    waf_cookie: Option<String>,
    captcha_until: Option<std::time::Instant>,
}

impl App {
    fn new() -> Self {
        let mut jar = Vec::new();
        let mut cookie_supplied = false;
        if let Ok(cookie) = std::env::var("DOUYIN_COOKIE") {
            cookie_supplied = !cookie.trim().is_empty();
            for part in cookie.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let k = k.trim();
                    if !k.is_empty() {
                        jar.push((k.to_string(), v.trim().to_string()));
                    }
                }
            }
        }
        let ms_token = jar
            .iter()
            .find(|(k, _)| k == "msToken")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| random_token(126));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(35))
            .build();
        App {
            agent,
            jar,
            ttwid: None,
            webid: random_digits(19),
            ms_token,
            last_request: None,
            cookie_supplied,
            waf_cookie: None,
            captcha_until: None,
        }
    }

    fn jar_get(&self, name: &str) -> Option<String> {
        self.jar
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }

    fn jar_set_if_absent(&mut self, name: &str, value: &str) {
        if self.jar_get(name).is_none() {
            self.jar.push((name.to_string(), value.to_string()));
        }
    }

    fn cookie_header(&self) -> String {
        self.jar
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn visitor_cookie(&self) -> String {
        ["ttwid", "msToken"]
            .iter()
            .filter_map(|k| self.jar_get(k).map(|v| format!("{}={}", k, v)))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn rotate_visitor(&mut self) {
        self.waf_cookie = None;
        if self.cookie_supplied {
            return;
        }
        self.jar.retain(|(k, _)| k != "ttwid" && k != "msToken");
        self.ttwid = None;
        self.ms_token = random_token(126);
        self.webid = random_digits(19);
        let _ = self.ensure_tokens();
    }

    fn throttle(&mut self) {
        let min = Duration::from_millis(260 + (random_u64() % 480) as u64);
        if let Some(last) = self.last_request {
            let elapsed = last.elapsed();
            if elapsed < min {
                std::thread::sleep(min - elapsed);
            }
        }
        self.last_request = Some(std::time::Instant::now());
    }

    fn absorb_cookies(&mut self, cookies: Vec<String>) {
        for raw in cookies {
            if let Some(pair) = raw.split(';').next() {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    if self.jar_get(k).is_none() {
                        self.jar.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
    }

    fn request_headers(&self, url: &str, headers: &[(String, String)]) -> Vec<(String, String)> {
        let mut out = headers.to_vec();
        if self.waf_cookie.is_none() || !(url.contains("douyin.com") || url.contains("iesdouyin.com")) {
            return out;
        }
        let waf = format!("_wafchallengeid={}", self.waf_cookie.clone().unwrap_or_default());
        if let Some((_, v)) = out.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("Cookie")) {
            v.push_str("; ");
            v.push_str(&waf);
        } else {
            out.push(("Cookie".into(), waf));
        }
        out
    }

    fn http_text(
        &mut self,
        method: &str,
        url: &str,
        ua: &str,
        headers: &[(String, String)],
        json_body: Option<&Value>,
    ) -> Result<String, String> {
        let mut last_err = String::new();
        let mut skip_throttle = false;
        for attempt in 0..4 {
            if !skip_throttle {
                self.throttle();
            }
            skip_throttle = false;
            let request_headers = self.request_headers(url, headers);
            let mut req = if method == "POST" {
                self.agent.post(url)
            } else {
                self.agent.get(url)
            };
            req = req.set("User-Agent", ua);
            for (k, v) in &request_headers {
                req = req.set(k, v);
            }
            let result = match json_body {
                Some(body) => req.send_json(body.clone()),
                None => req.call(),
            };
            match result {
                Ok(resp) => {
                    let set_cookies: Vec<String> = resp.all("set-cookie").into_iter().map(|s| s.to_string()).collect();
                    let text = resp.into_string().map_err(|e| format!("读取响应失败: {}", e))?;
                    if is_waf_challenge(&text) {
                        if let Some(cookie) = solve_waf(&text) {
                            self.waf_cookie = Some(cookie);
                            self.absorb_cookies(set_cookies);
                            last_err = "触发 WAF 验证，已求解".into();
                            if attempt < 2 {
                                skip_throttle = true;
                                continue;
                            }
                        }
                        return Err("触发抖音 WAF 验证且自动求解失败".into());
                    }
                    if url.contains("douyin.com") {
                        self.absorb_cookies(set_cookies);
                    }
                    if is_captcha_page(&text) {
                        self.waf_cookie = None;
                        self.captcha_until = Some(
                            std::time::Instant::now() + Duration::from_secs(600),
                        );
                        return Err("CAPTCHA: 抖音返回验证码中间页（IP 风控，本次不再继续请求）".into());
                    }
                    if text.trim().is_empty() && url.contains("/share/") && attempt < 3 {
                        self.waf_cookie = None;
                        last_err = "分享页返回空响应（可能被限流）".into();
                        std::thread::sleep(Duration::from_millis(
                            retry_delay_ms(attempt, 1800),
                        ));
                        continue;
                    }
                    if url.contains("/share/") {
                        self.waf_cookie = None;
                    }
                    return Ok(text);
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let body = resp.into_string().unwrap_or_default();
                    last_err = format!("HTTP {}: {}", code, clip(&body, 220));
                    if code == 429 || code >= 500 {
                        std::thread::sleep(Duration::from_millis(
                            retry_delay_ms(attempt, 600),
                        ));
                        continue;
                    }
                    return Err(last_err);
                }
                Err(ureq::Error::Transport(e)) => {
                    last_err = format!("网络错误: {}", e);
                    std::thread::sleep(Duration::from_millis(
                        retry_delay_ms(attempt, 600),
                    ));
                }
            }
        }
        Err(last_err)
    }

    fn ensure_ttwid(&mut self) -> Result<(), String> {
        if self.jar_get("ttwid").is_some() || self.ttwid.is_some() {
            return Ok(());
        }
        let body = json!({
            "region":"cn","aid":1768,"needFid":false,
            "service":"www.ixigua.com",
            "migrate_info":{"ticket":"","source":"node"},
            "cbUrlProtocol":"https","union":true
        });
        let resp = self.agent.post("https://ttwid.bytedance.com/ttwid/union/register/")
            .set("User-Agent", API_UA)
            .set("Content-Type", "text/plain")
            .send_json(body);
        let resp = match resp {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                return Err(format!("获取 ttwid 失败: HTTP {} {}", code, clip(&text, 160)));
            }
            Err(ureq::Error::Transport(e)) => return Err(format!("获取 ttwid 失败: {}", e)),
        };
        let set_cookie = resp.header("set-cookie").unwrap_or("").to_string();
        let ttwid = set_cookie
            .split(';')
            .next()
            .unwrap_or("")
            .trim_start_matches("ttwid=")
            .to_string();
        if ttwid.is_empty() {
            return Err("获取 ttwid 失败: 响应没有 ttwid".into());
        }
        self.ttwid = Some(ttwid.clone());
        self.jar_set_if_absent("ttwid", &ttwid);
        Ok(())
    }

    fn ensure_tokens(&mut self) -> Result<(), String> {
        self.jar_set_if_absent("msToken", &self.ms_token.clone());
        if !(self.jar_get("ttwid").is_some() || self.ttwid.is_some()) {
            self.ensure_ttwid()?;
        }
        Ok(())
    }

    fn api_headers(&self, referer: &str) -> Vec<(String, String)> {
        vec![
            ("Accept".into(), "application/json".into()),
            ("Accept-Language".into(), "zh-CN,zh;q=0.9".into()),
            ("Cookie".into(), self.cookie_header()),
            ("Referer".into(), referer.into()),
            ("Origin".into(), "https://www.douyin.com".into()),
            ("Content-Type".into(), "application/json".into()),
        ]
    }

fn signed_url(&self, path: &str, params: &[(String, String)], now: u64) -> String {
        let query = sign::form_urlencode(params);
        let bogus = sign::a_bogus(&query, API_UA, now);
        let tail = sign::form_urlencode(&[("a_bogus".to_string(), bogus)]);
        format!("https://www.douyin.com{path}?{query}&{tail}")
    }

    fn api_json(
        &mut self,
        path: &str,
        mut params: Vec<(String, String)>,
        referer: &str,
    ) -> Result<Value, String> {
        self.ensure_tokens()?;
        self.jar_set_if_absent("msToken", &self.ms_token.clone());
        if !params.iter().any(|(k, _)| k == "msToken") {
            params.push(("msToken".into(), self.ms_token.clone()));
        }
        let url = self.signed_url(path, &params, now_ms());
        let headers = self.api_headers(referer);
        let text = self.http_text("GET", &url, API_UA, &headers, None)?;
        if text.trim().is_empty() {
            return Err("抖音接口返回空响应（可能被风控或签名被拒）".into());
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| format!("抖音接口返回非 JSON: {} ({})", e, clip(&text, 180)))
    }

    fn search_direct(
        &mut self,
        query: &str,
        limit: usize,
        sort: &str,
        publish_time: &str,
    ) -> Result<Vec<VideoMeta>, String> {
        self.ensure_tokens()?;
        let webid = self.webid.clone();
        let limit_s = limit.to_string();
        let sort_code = match sort {
            "most_like" | "likes" | "1" => "1",
            "latest" | "new" | "2" => "2",
            _ => "0",
        };
        let time_code = match publish_time {
            "day" | "1" => "1",
            "week" | "7" => "7",
            "half_year" | "180" => "180",
            _ => "0",
        };
        let mut params = base_params();
        let filter = if sort_code != "0" || time_code != "0" { "1" } else { "0" };
        let pairs = [
            ("keyword", query), ("offset", "0"), ("search_channel", "aweme_video_web"),
            ("sort_type", sort_code), ("publish_time", time_code), ("count", limit_s.as_str()),
            ("enable_history", "1"), ("search_source", "tab_search"), ("query_correct_type", "1"),
            ("is_filter_search", filter), ("from_group_id", "7378810571505847586"),
            ("need_filter_settings", "1"), ("list_type", "multi"),
        ];
        params.extend(pairs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())));
        if sort_code != "0" || time_code != "0" {
            params.push((
                "filter_selected".into(),
                json!({"sort_type": sort_code, "publish_time": time_code}).to_string(),
            ));
        }
        params.push(("webid".into(), webid));
        let referer = format!(
            "https://www.douyin.com/search/{}?type=video",
            sign::form_urlencode(&[("q".into(), query.into())]).trim_start_matches("q=")
        );
        let value = self.api_json("/aweme/v1/web/general/search/single/", params, &referer)?;
        let code = as_u64(value.get("status_code").unwrap_or(&json!(0)));
        if code == 2483 {
            return Err("抖音搜索接口要求登录（status_code 2483）".into());
        }
        if code != 0 {
            return Err(format!(
                "搜索失败: status_code={} {}",
                code,
                clip(value.get("status_msg").and_then(|v| v.as_str()).unwrap_or(""), 160)
            ));
        }
        let mut videos = Vec::new();
        if let Some(data) = value.get("data").and_then(|v| v.as_array()) {
            for row in data {
                let info = row.get("aweme_info").unwrap_or(row);
                if let Some(meta) = parse_aweme_info(info) {
                    videos.push(meta);
                }
            }
        }
        videos.truncate(limit);
        Ok(videos)
    }

    fn search_fallback(
        &mut self,
        query: &str,
        limit: usize,
        sort: &str,
        publish_time: &str,
    ) -> Result<SearchFallback, String> {
        let q = format!("{} 抖音", query);
        let encoded = sign::form_urlencode(&[("q".into(), q)]);
        let url = format!("https://www.bing.com/videos/search?{encoded}&FORM=HDRSC2");
        let headers = vec![
            ("Accept".into(), "text/html,application/xhtml+xml".into()),
            ("Accept-Language".into(), "zh-CN,zh;q=0.9".into()),
            ("Referer".into(), "https://www.bing.com/".into()),
        ];
        let html = self.http_text("GET", &url, API_UA, &headers, None)?;
        if html.contains("验证") || html.contains("captcha") {
            return Err("匿名视频索引（Bing）暂时触发访问限制".into());
        }
        let ids = extract_douyin_video_ids(&html);
        if ids.is_empty() {
            return Err("匿名视频索引未发现抖音视频链接（query 可能无结果）".into());
        }
        let mut metas = Vec::new();
        let mut captcha = false;
        for id in &ids {
            if metas.len() >= limit {
                break;
            }
            match self.share_video(id) {
                Ok(meta) => metas.push(meta),
                Err(e) if e.starts_with("CAPTCHA") => {
                    captcha = true;
                    break;
                }
                Err(_) => continue,
            }
        }
        if captcha || metas.is_empty() {
            match self.search_related(&ids, query, limit, sort, publish_time) {
                Ok((videos, filtered_empty)) => {
                    return Ok(SearchFallback {
                        videos,
                        filtered_empty,
                        source: "bing_video_search_plus_douyin_related",
                        note: Some("抖音分享页触发验证码，已改用抖音公开相关视频接口；返回的仍是真实抖音视频".into()),
                    });
                }
                Err(e) if metas.is_empty() => {
                    let why = if captcha { "分享页触发验证码" } else { "分享页无可用数据" };
                    return Err(format!("{}；相关视频兜底失败：{}", why, e));
                }
                Err(_) => {}
            }
        }
        let (metas, filtered_empty) = finalize_metas(metas, sort, publish_time);
        Ok(SearchFallback {
            videos: metas,
            filtered_empty,
            source: "bing_video_search_plus_douyin_share",
            note: None,
        })
    }

    fn search_related(
        &mut self,
        ids: &[String],
        query: &str,
        limit: usize,
        sort: &str,
        publish_time: &str,
    ) -> Result<(Vec<VideoMeta>, bool), String> {
        let mut exact = Vec::new();
        let mut extra = Vec::new();
        let mut seen = HashSet::new();
        for seed in ids.iter().take(8) {
            let mut params = base_params();
            let pairs = [("aweme_id", seed.as_str()), ("count", "10")];
            params.extend(pairs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())));
            let value = match self.api_json(
                "/aweme/v1/web/aweme/related/",
                params,
                "https://www.douyin.com/",
            ) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if let Some(rows) = value.get("aweme_list").and_then(|v| v.as_array()) {
                for row in rows {
                    let Some(meta) = parse_aweme_info(row) else { continue };
                    if !seen.insert(meta.aweme_id.clone()) {
                        continue;
                    }
                    if query_matches(&meta.desc, query) {
                        exact.push(meta);
                    } else if extra.len() < limit {
                        extra.push(meta);
                    }
                }
            }
            if exact.len() >= limit {
                break;
            }
        }
        let mut metas = exact;
        if metas.len() < limit {
            metas.extend(extra.into_iter().take(limit - metas.len()));
        }
        metas.truncate(limit);
        if metas.is_empty() {
            return Err("抖音相关视频接口未返回可用数据".into());
        }
        let (metas, filtered_empty) = finalize_metas(metas, sort, publish_time);
        Ok((metas, filtered_empty))
    }

    fn share_video(&mut self, id: &str) -> Result<VideoMeta, String> {
        if let Some(until) = self.captcha_until {
            if std::time::Instant::now() < until {
                return Err("CAPTCHA: 分享页处于验证码冷却期".into());
            }
            self.captcha_until = None;
        }
        let _ = self.ensure_tokens();
        let variants = [
            ("https://www.iesdouyin.com", MOBILE_UA),
            ("https://www.douyin.com", API_UA),
        ];
        let mut last = String::new();
        for (index, (host, ua)) in variants.iter().enumerate() {
            if index > 0 {
                self.rotate_visitor();
                std::thread::sleep(Duration::from_millis(retry_delay_ms(1, 500)));
            }
            let url = format!("{host}/share/video/{id}/");
            let cookie = self.visitor_cookie();
            let mut headers = vec![
                ("Accept".into(), "text/html,application/xhtml+xml".into()),
                ("Accept-Language".into(), "zh-CN,zh;q=0.9".into()),
            ];
            if !cookie.is_empty() {
                headers.push(("Cookie".into(), cookie));
            }
            match self.http_text("GET", &url, ua, &headers, None) {
                Ok(html) => match parse_share_html(&html, id) {
                    Ok(meta) => return Ok(meta),
                    Err(e) => last = e,
                },
                Err(e) => {
                    let stop = e.starts_with("CAPTCHA");
                    last = e;
                    if stop {
                        break;
                    }
                }
            }
        }
        Err(if last.is_empty() {
            "分享页为空".into()
        } else {
            last
        })
    }

    fn comments(
        &mut self,
        input: &str,
        limit: usize,
    ) -> Result<(Vec<Value>, u64, bool, Option<String>), String> {
        let id = match extract_video_id(input) {
            Some(id) => id,
            None => self.resolve_video_id(input)?,
        };
        let mut all: Vec<Value> = Vec::new();
        let mut cursor = 0u64;
        let mut total = 0u64;
        let mut has_more = false;
        while all.len() < limit {
            let cursor_s = cursor.to_string();
            let mut params = base_params();
            let pairs = [
                ("aweme_id", id.as_str()), ("cursor", cursor_s.as_str()), ("count", "20"),
                ("item_type", "0"), ("insert_ids", ""), ("whale_cut_token", ""),
                ("cut_version", "1"), ("rcFT", ""),
            ];
            params.extend(pairs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())));
            let value = self.api_json("/aweme/v1/web/comment/list/", params, "https://www.douyin.com/")?;
            let code = as_u64(value.get("status_code").unwrap_or(&json!(0)));
            if code != 0 {
                return Err(format!(
                    "评论接口失败: status_code={} {}",
                    code,
                    clip(value.get("status_msg").and_then(|v| v.as_str()).unwrap_or(""), 160)
                ));
            }
            total = total.max(as_u64(value.get("total").unwrap_or(&json!(0))));
            let page = value.get("comments").and_then(|v| v.as_array());
            let page_len = page.map(|p| p.len()).unwrap_or(0);
            if let Some(page) = page {
                for c in page {
                    if all.len() >= limit {
                        break;
                    }
                    all.push(comment_to_json(c));
                }
            }
            has_more = as_u64(value.get("has_more").unwrap_or(&json!(0))) != 0;
            cursor = as_u64(value.get("cursor").unwrap_or(&json!(cursor)));
            if page_len == 0 || !has_more {
                break;
            }
        }
        let next = if has_more { Some(cursor.to_string()) } else { None };
        Ok((all, total, has_more, next))
    }

    fn resolve_video_id(&mut self, input: &str) -> Result<String, String> {
        if let Some(id) = extract_video_id(input) {
            return Ok(id);
        }
        let url = input.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("无法从输入中识别视频 ID 或链接".into());
        }
        let resp = self.agent.get(url)
            .set("User-Agent", MOBILE_UA)
            .set("Accept", "text/html,application/xhtml+xml")
            .call()
            .map_err(|e| format!("解析视频链接失败: {}", e))?;
        extract_video_id(resp.get_url()).ok_or_else(|| "链接跳转后未识别到视频 ID".into())
    }

}

fn finalize_metas(
    mut metas: Vec<VideoMeta>,
    sort: &str,
    publish_time: &str,
) -> (Vec<VideoMeta>, bool) {
    let had = !metas.is_empty();
    let now = now_ms() / 1000;
    let days = match publish_time {
        "day" | "1" => Some(1),
        "week" | "7" => Some(7),
        "half_year" | "180" => Some(180),
        _ => None,
    };
    if let Some(days) = days {
        metas.retain(|m| now.saturating_sub(m.create_time) <= days * 86400);
    }
    match sort {
        "most_like" | "likes" | "1" => metas.sort_by(|a, b| b.digg_count.cmp(&a.digg_count)),
        "latest" | "new" | "2" => metas.sort_by(|a, b| b.create_time.cmp(&a.create_time)),
        _ => {}
    }
    let filtered_empty = had && metas.is_empty();
    (metas, filtered_empty)
}

fn parse_aweme_info(info: &Value) -> Option<VideoMeta> {
    let id = info.get("aweme_id").map(as_str).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let empty = json!({});
    let stats = info.get("statistics").unwrap_or(&empty);
    let author = info.get("author").unwrap_or(&empty);
    Some(VideoMeta {
        aweme_id: id,
        desc: info.get("desc").map(as_str).unwrap_or_default(),
        author: author.get("nickname").map(as_str).unwrap_or_default(),
        digg_count: as_u64(stats.get("digg_count").unwrap_or(&json!(0))),
        comment_count: as_u64(stats.get("comment_count").unwrap_or(&json!(0))),
        create_time: as_u64(info.get("create_time").unwrap_or(&json!(0))),
    })
}

fn parse_share_html(html: &str, expected_id: &str) -> Result<VideoMeta, String> {
    let marker = "_ROUTER_DATA = ";
    let start = html
        .find(marker)
        .ok_or_else(|| "分享页缺少 _ROUTER_DATA（可能被风控）".to_string())?
        + marker.len();
    let tail = &html[start..];
    let end = tail
        .find("</script>")
        .ok_or_else(|| "分享页数据不完整".to_string())?;
    let raw = tail[..end].trim().trim_end_matches(';').trim();
    let value: Value = serde_json::from_str(raw)
        .map_err(|e| format!("分享页 JSON 解析失败: {}", e))?;
    let loader = value
        .get("loaderData")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "分享页缺少 loaderData".to_string())?;
    for page in loader.values() {
        let Some(res) = page.get("videoInfoRes") else { continue };
        let items = res.get("item_list").and_then(|v| v.as_array());
        if let Some(items) = items {
            if let Some(item) = items.first() {
                let mut meta = parse_aweme_info(item)
                    .ok_or_else(|| "分享页视频数据为空".to_string())?;
                if meta.aweme_id.is_empty() {
                    meta.aweme_id = expected_id.to_string();
                }
                return Ok(meta);
            }
        }
        if let Some(filters) = res.get("filter_list").and_then(|v| v.as_array()) {
            if let Some(reason) = filters
                .first()
                .and_then(|f| f.get("filter_reason"))
                .and_then(|v| v.as_str())
            {
                if !reason.is_empty() {
                    return Err(format!("分享页视频不可见: {}", reason));
                }
            }
        }
    }
    Err("分享页没有可用视频数据".into())
}

fn comment_to_json(c: &Value) -> Value {
    let user = c.get("user").cloned().unwrap_or_else(|| json!({}));
    let reply = c
        .get("reply_comment_total")
        .or_else(|| c.get("reply_count"))
        .or_else(|| c.get("sub_comment_count"))
        .map(as_u64)
        .unwrap_or(0);
    let ip = c.get("ip_label").and_then(|v| v.as_str()).unwrap_or("");
    let ip_value = if ip.is_empty() { Value::Null } else { json!(ip) };
    json!({
        "comment_id": c.get("cid").or_else(|| c.get("comment_id")).map(as_str).unwrap_or_default(),
        "text": c.get("text").map(as_str).unwrap_or_default(),
        "digg_count": as_u64(c.get("digg_count").unwrap_or(&json!(0))),
        "user": user.get("nickname").map(as_str).unwrap_or_default(),
        "user_id": user.get("uid").map(as_str).unwrap_or_default(),
        "create_time": as_u64(c.get("create_time").unwrap_or(&json!(0))),
        "ip_label": ip_value,
        "reply_count": reply
    })
}

fn arg_str(args: &Map<String, Value>, name: &str) -> Option<String> {
    args.get(name).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn arg_limit(args: &Map<String, Value>, default: usize, max: usize) -> Result<usize, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v
                .as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                .ok_or_else(|| "limit 必须是正整数".to_string())?;
            if n == 0 {
                return Err("limit 必须大于 0".into());
            }
            if n > max as u64 {
                return Err(format!("limit 最大为 {}", max));
            }
            Ok(n as usize)
        }
    }
}

fn tool_error(text: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": true
    })
}

fn tool_ok(result: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": serde_json::to_string(&result).unwrap_or_default()}],
        "isError": false
    })
}

fn search_payload(query: &str, fb: SearchFallback, direct_err: Option<String>) -> Result<Value, String> {
    if fb.videos.is_empty() && !fb.filtered_empty {
        return Err(match direct_err {
            Some(e) => format!("搜索失败：{}；匿名搜索也未取得结果", e),
            None => "匿名搜索源未返回可访问的抖音视频；请稍后重试或设置 DOUYIN_COOKIE".into(),
        });
    }
    let mut note = fb.note;
    if let Some(e) = direct_err {
        let extra = note.take().map(|n| format!("；{}", n)).unwrap_or_default();
        note = Some(format!(
            "抖音接口失败（{}），已使用匿名公开索引{}；结果仍是真实抖音视频",
            e, extra
        ));
    }
    let mut out = json!({
        "query": query,
        "count": fb.videos.len(),
        "source": fb.source,
        "videos": fb.videos.iter().map(VideoMeta::to_json).collect::<Vec<_>>()
    });
    if let Some(n) = note {
        out["note"] = json!(n);
    }
    Ok(out)
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "search_videos",
                "description": "按关键词搜索抖音公开视频，返回视频 ID、标题/描述、作者、点赞数、评论数、分享链接和发布时间。匿名模式使用公开视频索引发现真实抖音视频，分享页受限时改用抖音相关视频接口；配置 DOUYIN_COOKIE 后优先走抖音搜索接口。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "搜索关键词", "minLength": 1, "maxLength": 100},
                        "limit": {"type": "integer", "description": "返回数量，默认 10，最大 30", "default": 10, "minimum": 1, "maximum": 30},
                        "sort": {"type": "string", "description": "排序：relevance（综合）、most_like（最多点赞）、latest（最新）", "enum": ["relevance", "most_like", "latest"], "default": "relevance"},
                        "publish_time": {"type": "string", "description": "发布时间筛选：all、day、week、half_year", "enum": ["all", "day", "week", "half_year"], "default": "all"}
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            },
            {
                "name": "get_comments",
                "description": "读取抖音视频评论（只读）。支持视频 ID、douyin.com/video/... 或 v.douyin.com 短链；返回评论内容、点赞数、用户昵称、时间、IP 属地和回复数。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "video_id": {"type": "string", "description": "视频 ID 或抖音视频链接", "minLength": 1},
                        "limit": {"type": "integer", "description": "返回评论数量，默认 20，最大 50", "default": 20, "minimum": 1, "maximum": 50}
                    },
                    "required": ["video_id"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn call_tool(app: &mut App, name: &str, args: &Map<String, Value>) -> Value {
    match name {
        "search_videos" => {
            let query = match arg_str(args, "query") {
                Some(q) if !q.trim().is_empty() => q.trim().to_string(),
                _ => return tool_error("参数 query 必填且不能为空"),
            };
            if query.chars().count() > 100 {
                return tool_error("query 最长为 100 个字符");
            }
            let limit = match arg_limit(args, 10, MAX_SEARCH_LIMIT) {
                Ok(n) => n,
                Err(e) => return tool_error(&e),
            };
            let sort = arg_str(args, "sort").unwrap_or_default();
            let time = arg_str(args, "publish_time").unwrap_or_default();
            if app.cookie_supplied {
                match app.search_direct(&query, limit, &sort, &time) {
                    Ok(videos) => {
                        return tool_ok(json!({
                            "query": query,
                            "count": videos.len(),
                            "source": "douyin_web_api",
                            "videos": videos.iter().map(VideoMeta::to_json).collect::<Vec<_>>()
                        }));
                    }
                    Err(direct_err) => match app.search_fallback(&query, limit, &sort, &time) {
                        Ok(fb) => match search_payload(&query, fb, Some(direct_err)) {
                            Ok(value) => return tool_ok(value),
                            Err(e) => return tool_error(&e),
                        },
                        Err(fb_err) => {
                            return tool_error(&format!(
                                "搜索失败：{}；匿名备用源失败：{}。请设置 DOUYIN_COOKIE 后重试",
                                direct_err, fb_err
                            ));
                        }
                    },
                }
            }
            match app.search_fallback(&query, limit, &sort, &time) {
                Ok(fb) => match search_payload(&query, fb, None) {
                    Ok(value) => tool_ok(value),
                    Err(e) => tool_error(&e),
                },
                Err(e) => tool_error(&format!(
                    "搜索失败：{}。抖音搜索接口当前要求登录，请设置 DOUYIN_COOKIE 后重试",
                    e
                )),
            }
        }
        "get_comments" => {
            let input = match arg_str(args, "video_id") {
                Some(s) if !s.trim().is_empty() => s,
                _ => return tool_error("参数 video_id 必填且不能为空"),
            };
            let limit = match arg_limit(args, 20, MAX_COMMENT_LIMIT) {
                Ok(n) => n,
                Err(e) => return tool_error(&e),
            };
            match app.comments(&input, limit) {
                Ok((comments, total, has_more, next_cursor)) => tool_ok(json!({
                    "video_id": extract_video_id(&input).unwrap_or_else(|| input.clone()),
                    "count": comments.len(),
                    "total": total,
                    "has_more": has_more,
                    "next_cursor": next_cursor,
                    "source": "douyin_web_api",
                    "comments": comments
                })),
                Err(e) => tool_error(&format!("读取评论失败：{}", e)),
            }
        }
        _ => tool_error(&format!("未知工具: {}", name)),
    }
}

fn response_ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn response_err(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn write_json(out: &mut impl Write, value: &Value) {
    if let Ok(line) = serde_json::to_string(value) {
        let _ = writeln!(out, "{}", line);
        let _ = out.flush();
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut app = App::new();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                write_json(&mut out, &response_err(Value::Null, -32700, "Parse error"));
                continue;
            }
        };
        let Some(obj) = msg.as_object() else {
            write_json(&mut out, &response_err(Value::Null, -32600, "Invalid Request"));
            continue;
        };
        let id = obj.get("id").cloned();
        let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if id.is_none() {
            // Notifications (including notifications/initialized) are ignored.
            if method == "exit" {
                break;
            }
            continue;
        }
        let id = id.unwrap_or(Value::Null);
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                let protocol = match requested {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                    _ => "2024-11-05",
                };
                write_json(
                    &mut out,
                    &response_ok(
                        id,
                        json!({
                            "protocolVersion": protocol,
                            "capabilities": {"tools": {"listChanged": false}},
                            "serverInfo": {"name": "douyin-mcp", "version": env!("CARGO_PKG_VERSION")},
                            "instructions": "只读工具：搜索抖音公开视频、读取视频评论。优先使用 get_comments 前先用 search_videos 找到 video_id。"
                        }),
                    ),
                );
            }
            "tools/list" => {
                write_json(&mut out, &response_ok(id, tools_list()));
            }
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str());
                let args = params
                    .get("arguments")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                let result = match name {
                    Some(name) => call_tool(&mut app, name, &args),
                    None => tool_error("tools/call 缺少 name"),
                };
                write_json(&mut out, &response_ok(id, result));
            }
            "ping" => {
                write_json(&mut out, &response_ok(id, json!({})));
            }
            _ => {
                write_json(&mut out, &response_err(id, -32601, "Method not found"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_id_forms() {
        assert_eq!(extract_video_id("7639001649918397736").as_deref(), Some("7639001649918397736"));
        assert_eq!(extract_video_id("https://www.douyin.com/video/7639001649918397736?x=1").as_deref(), Some("7639001649918397736"));
        assert_eq!(extract_video_id("https://www.iesdouyin.com/share/video/7639001649918397736/").as_deref(), Some("7639001649918397736"));
        assert_eq!(extract_video_id("https://www.douyin.com/note/7639001649918397736").as_deref(), Some("7639001649918397736"));
        assert_eq!(extract_video_id("nonsense"), None);
    }

    #[test]
    fn douyin_ids_from_search_html() {
        let html = r#"<a href="https://m.so.com/jump?u=https%3A%2F%2Fwww.douyin.com%2Fvideo%2F7582591911896042801%3Ffrom%3D360box">x</a><a href="https://www.douyin.com/video/7583273106664607018">y</a>"#;
        assert_eq!(
            extract_douyin_video_ids(html),
            vec!["7582591911896042801".to_string(), "7583273106664607018".to_string()]
        );
    }

    #[test]
    fn share_data_parses() {
        let html = r#"<script>_ROUTER_DATA = {"loaderData":{"video_(id)/page":{"videoInfoRes":{"item_list":[{"aweme_id":"7639001649918397736","desc":"测试标题","create_time":1778626800,"author":{"nickname":"测试作者","uid":"1"},"statistics":{"digg_count":10,"comment_count":2,"share_count":3,"collect_count":4},"video":{"duration":1200,"cover":{"url_list":["https://example/cover.jpg"]}}}]}}}};</script>"#;
        let meta = parse_share_html(html, "7639001649918397736").unwrap();
        assert_eq!(meta.desc, "测试标题");
        assert_eq!(meta.author, "测试作者");
        assert_eq!(meta.digg_count, 10);
        assert_eq!(meta.comment_count, 2);
    }

    #[test]
    fn tool_limits() {
        let args = json!({"limit": 0}).as_object().unwrap().clone();
        assert!(arg_limit(&args, 10, 30).is_err());
        let args = json!({"limit": 31}).as_object().unwrap().clone();
        assert!(arg_limit(&args, 10, 30).is_err());
        let args = json!({}).as_object().unwrap().clone();
        assert_eq!(arg_limit(&args, 10, 30).unwrap(), 10);
    }

    #[test]
    fn query_matching_and_captcha_detection() {
        assert!(query_matches("今天和猫咪玩 #猫咪日常", "猫"));
        assert!(query_matches("带大家来吃我从小吃到大的店 #美食", "美食"));
        assert!(!query_matches("今天去公园散步", "猫"));
        assert!(is_captcha_page("<html>captcha/index.js TTGCaptcha</html>"));
        assert!(!is_captcha_page("<html>normal page</html>"));
    }

    #[test]
    fn waf_challenge_solver() {
        let prefix = b"abc";
        let target = Sha256::digest(b"abc123");
        let raw = format!(
            r#"{{"v":{{"a":"{}","b":1,"c":"{}"}},"s":"x"}}"#,
            base64::engine::general_purpose::STANDARD.encode(prefix).trim_end_matches('='),
            base64::engine::general_purpose::STANDARD.encode(target).trim_end_matches('=')
        );
        let html = format!(r#"var wci="_wafchallengeid",cs="{}"; function s256(){{}}"#,
            base64::engine::general_purpose::STANDARD.encode(raw).trim_end_matches('='));
        assert!(solve_waf(&html).is_some());
    }
}
