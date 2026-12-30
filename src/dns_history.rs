use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Deserialize, Debug)]
struct OtxResponse {
    passive_dns: Option<Vec<OtxRecord>>,
}

#[derive(Deserialize, Debug)]
struct OtxRecord {
    address: Option<String>,
    first: Option<String>,
    last: Option<String>,
    hostname: Option<String>,
    record_type: Option<String>,
    asn: Option<String>,
}

#[derive(Serialize)]
pub struct DnsHistoryItem {
    pub record_type: String,
    pub hostname: String,
    pub address: String,
    pub first_seen: String,
    pub last_seen: String,
    pub asn: String,
}

#[derive(Serialize)]
pub struct DnsHistoryResponse {
    pub ok: bool,
    pub domain: String,
    pub total: usize,
    pub items: Vec<DnsHistoryItem>,
    pub error: Option<String>,
}

pub async fn fetch_dns_history(raw_domain: &str) -> DnsHistoryResponse {
    let domain = raw_domain
        .trim()
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();

    if domain.is_empty() {
        return err_res(&domain, "Masukkan nama domain yang valid.");
    }

    let api_key = match env::var("OTX_API_KEY") {
        Ok(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            return err_res(
                &domain,
                "OTX_API_KEY belum diatur di server (tambahkan Environment=\"OTX_API_KEY=...\" di service rust-whois).",
            )
        }
    };

    let url = format!(
        "https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns",
        domain
    );

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&api_key) {
        headers.insert("X-OTX-API-KEY", val);
    }

    let client = match reqwest::Client::builder()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => return err_res(&domain, &format!("Gagal membuat HTTP client: {}", e)),
    };

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => return err_res(&domain, &format!("Gagal menghubungi AlienVault OTX: {}", e)),
    };

    if !resp.status().is_success() {
        return err_res(
            &domain,
            &format!("AlienVault OTX mengembalikan status HTTP {}", resp.status()),
        );
    }

    let parsed: OtxResponse = match resp.json().await {
        Ok(p) => p,
        Err(e) => return err_res(&domain, &format!("Gagal membaca JSON dari OTX: {}", e)),
    };

    let items: Vec<DnsHistoryItem> = parsed
        .passive_dns
        .unwrap_or_default()
        .into_iter()
        .map(|r| DnsHistoryItem {
            record_type: r.record_type.unwrap_or_else(|| "-".to_string()),
            hostname: r.hostname.unwrap_or_else(|| "-".to_string()),
            address: r.address.unwrap_or_else(|| "-".to_string()),
            first_seen: r.first.unwrap_or_else(|| "-".to_string()),
            last_seen: r.last.unwrap_or_else(|| "-".to_string()),
            asn: r.asn.unwrap_or_else(|| "-".to_string()),
        })
        .collect();

    DnsHistoryResponse {
        ok: true,
        domain,
        total: items.len(),
        items,
        error: None,
    }
}

fn err_res(domain: &str, msg: &str) -> DnsHistoryResponse {
    DnsHistoryResponse {
        ok: false,
        domain: domain.to_string(),
        total: 0,
        items: vec![],
        error: Some(msg.to_string()),
    }
}
