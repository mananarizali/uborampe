use serde::Serialize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Daftar 150 ekstensi domain yang didukung
pub const SUPPORTED_TLDS: &[&str] = &[
    "ai.id", "co.id", "biz.id", "web.id", "ac.id", "my.id", "or.id", "sch.id",
    "com", "id", "ai", "net", "org", "shop", "info", "online", "ac", "academy",
    "actor", "agency", "asia", "band", "best", "bike", "biz", "blog", "bond",
    "business", "cafe", "camera", "care", "cfd", "church", "city", "click",
    "cloud", "club", "co", "codes", "coffee", "community", "company", "computer",
    "consulting", "cool", "coupons", "credit", "deals", "design", "dev", "digital",
    "discount", "dog", "download", "email", "exchange", "expert", "express",
    "finance", "fitness", "flights", "forum", "fund", "furniture", "global",
    "gold", "golf", "group", "guru", "house", "icu", "in", "ink", "institute",
    "io", "kitchen", "land", "lease", "legal", "life", "lighting", "limited",
    "limo", "link", "live", "loan", "loans", "love", "ltd", "me", "media", "men",
    "movie", "network", "news", "ninja", "partners", "party", "pet", "photography",
    "pictures", "pink", "pizza", "property", "pw", "review", "run", "sale", "salon",
    "sbs", "school", "science", "services", "sh", "shoes", "shopping", "show",
    "site", "soccer", "social", "software", "solar", "space", "store", "studio",
    "style", "support", "tattoo", "tax", "taxi", "team", "tech", "theater", "tips",
    "today", "tools", "top", "tours", "town", "toys", "trade", "travel",
    "university", "vacations", "video", "vision", "website", "wiki", "win", "world",
    "wtf", "xyz", "zone",
];

#[derive(Serialize)]
pub struct WhoisResult {
    pub domain: String,
    pub tld: String,
    pub is_supported_tld: bool,
    pub whois_server: String,
    pub raw_data: String,
    pub registrar: Option<String>,
    pub creation_date: Option<String>,
    pub expiry_date: Option<String>,
    pub name_servers: Vec<String>,
    pub status: Vec<String>,
    pub error: Option<String>,
}

pub async fn lookup_whois(raw_input: &str) -> WhoisResult {
    let domain = clean_domain(raw_input);
    if domain.is_empty() || !domain.contains('.') {
        return error_result(
            domain,
            "-".to_string(),
            false,
            "Format domain tidak valid (contoh: google.com atau domain.co.id).",
        );
    }

    // Deteksi ekstensi dari daftar (cek second-level seperti .co.id lebih dulu)
    let matched_tld = SUPPORTED_TLDS
        .iter()
        .find(|&&ext| domain.ends_with(&format!(".{}", ext)))
        .map(|s| s.to_string());

    let (tld, is_supported_tld) = match matched_tld {
        Some(t) => (t, true),
        None => {
            let fallback = domain.rsplit('.').next().unwrap_or("").to_lowercase();
            (fallback, false)
        }
    };

    // Untuk query ke IANA, selalu gunakan top-level label (mis. co.id -> id)
    let iana_tld = tld.rsplit('.').next().unwrap_or(&tld);

    // 1. Cari server WHOIS untuk TLD ini
    let mut server = match get_known_server(&tld).or_else(|| get_known_server(iana_tld)) {
        Some(s) => s.to_string(),
        None => match discover_iana_server(iana_tld).await {
            Ok(s) => s,
            Err(e) => {
                return error_result(
                    domain,
                    tld.clone(),
                    is_supported_tld,
                    &format!("Gagal menemukan server WHOIS untuk .{}: {}", tld, e),
                )
            }
        },
    };

    // 2. Kueri pertama ke server WHOIS registry
    let query_str = if server.contains("verisign-grs.com") {
        format!("={}", domain)
    } else {
        domain.clone()
    };

    let mut raw_response = match tcp_whois_query(&server, &query_str).await {
        Ok(res) => res,
        Err(e) => {
            return error_result(
                domain,
                tld,
                is_supported_tld,
                &format!("Gagal kueri ke {}: {}", server, e),
            )
        }
    };

    // 3. Cek apakah ada referral server (misal dari verisign ke registrar)
    if let Some(referral) = extract_field(&raw_response, &["registrar whois server", "whois"]) {
        let ref_clean = referral
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_string();

        if !ref_clean.is_empty()
            && !ref_clean.eq_ignore_ascii_case(&server)
            && !ref_clean.contains(' ')
        {
            if let Ok(ref_res) = tcp_whois_query(&ref_clean, &domain).await {
                if ref_res.len() > 50 {
                    server = format!("{} -> {}", server, ref_clean);
                    raw_response = ref_res;
                }
            }
        }
    }

    // 4. Ekstrak field penting
    let registrar = extract_field(&raw_response, &["registrar", "sponsoring registrar"]);
    let creation_date = extract_field(
        &raw_response,
        &["creation date", "created on", "registered on", "created"],
    );
    let expiry_date = extract_field(
        &raw_response,
        &[
            "registry expiry date",
            "registrar registration expiration date",
            "expiration date",
            "expiry date",
            "expires on",
        ],
    );
    let name_servers =
        extract_multi_field(&raw_response, &["name server", "nserver", "nameserver"]);
    let status = extract_multi_field(&raw_response, &["domain status", "status"]);

    WhoisResult {
        domain,
        tld,
        is_supported_tld,
        whois_server: server,
        raw_data: raw_response,
        registrar,
        creation_date,
        expiry_date,
        name_servers,
        status,
        error: None,
    }
}

fn clean_domain(input: &str) -> String {
    input
        .trim()
        .trim_start_matches(['-', '*', '•', ' '])
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .trim_end_matches('.')
        .to_string()
}


fn get_known_server(tld: &str) -> Option<&'static str> {
    match tld {
        "com" | "net" => Some("whois.verisign-grs.com"),
        "org" => Some("whois.pir.org"),
        "id" | "ai.id" | "co.id" | "biz.id" | "web.id" | "ac.id" | "my.id" | "or.id"
        | "sch.id" => Some("whois.id"),
        "io" => Some("whois.nic.io"),
        "co" => Some("whois.registry.co"),
        "ai" => Some("whois.nic.ai"),
        "info" => Some("whois.afilias.net"),
        "me" => Some("whois.nic.me"),
        "asia" => Some("whois.nic.asia"),
        "biz" => Some("whois.nic.biz"),
        "dev" => Some("whois.nic.google"),
        "in" => Some("whois.registry.in"),
        "pw" => Some("whois.nic.pw"),
        "sh" => Some("whois.nic.sh"),
        "xyz" => Some("whois.nic.xyz"),
        "top" => Some("whois.nic.top"),
        "club" => Some("whois.nic.club"),
        "cloud" => Some("whois.nic.cloud"),
        "online" | "site" | "space" | "store" | "tech" | "website" => Some("whois.nic.tech"),
        _ => None,
    }
}

async fn discover_iana_server(tld: &str) -> Result<String, String> {
    let resp = tcp_whois_query("whois.iana.org", tld).await?;
    extract_field(&resp, &["whois"])
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Server WHOIS tidak ditemukan di IANA.".to_string())
}

async fn tcp_whois_query(server: &str, query: &str) -> Result<String, String> {
    let addr = format!("{}:43", server);
    let mut stream = timeout(Duration::from_secs(7), TcpStream::connect(&addr))
        .await
        .map_err(|_| "Koneksi timeout (7 detik)".to_string())?
        .map_err(|e| format!("Koneksi TCP gagal: {}", e))?;

    let payload = format!("{}\r\n", query);
    timeout(Duration::from_secs(5), stream.write_all(payload.as_bytes()))
        .await
        .map_err(|_| "Gagal mengirim query (timeout)".to_string())?
        .map_err(|e| format!("Write error: {}", e))?;

    let mut buffer = Vec::new();
    timeout(Duration::from_secs(7), stream.read_to_end(&mut buffer))
        .await
        .map_err(|_| "Gagal membaca respons (timeout)".to_string())?
        .map_err(|e| format!("Read error: {}", e))?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

fn extract_field(raw: &str, keys: &[&str]) -> Option<String> {
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key_clean = k.trim().to_lowercase();
            if keys.iter().any(|&target| key_clean == target) {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn extract_multi_field(raw: &str, keys: &[&str]) -> Vec<String> {
    let mut results = Vec::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key_clean = k.trim().to_lowercase();
            if keys.iter().any(|&target| key_clean == target) {
                let val = v.trim().to_string();
                if !val.is_empty() && !results.contains(&val) {
                    results.push(val);
                }
            }
        }
    }
    results
}

fn error_result(domain: String, tld: String, is_supported_tld: bool, msg: &str) -> WhoisResult {
    WhoisResult {
        domain,
        tld,
        is_supported_tld,
        whois_server: "-".to_string(),
        raw_data: String::new(),
        registrar: None,
        creation_date: None,
        expiry_date: None,
        name_servers: vec![],
        status: vec![],
        error: Some(msg.to_string()),
    }
}
