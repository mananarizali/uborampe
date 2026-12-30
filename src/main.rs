mod dig;
mod dns_history;
mod file_tools;
mod nettools;
mod ssl_checker;
mod ssl_tools;
mod whois;

use axum::{
    extract::{DefaultBodyLimit, Multipart, Query},
    http::{header, HeaderMap},
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Deserialize)]
struct WhoisParams {
    domain: String,
}

#[derive(Deserialize)]
struct BulkWhoisPayload {
    domains: String,
}

#[derive(Serialize)]
struct BulkWhoisResponse {
    results: Vec<whois::WhoisResult>,
}

#[derive(Deserialize)]
struct DigParams {
    domain: String,
    record_type: Option<String>,
    resolver: Option<String>,
}

#[derive(Deserialize)]
struct DigGlobalParams {
    domain: String,
    record_type: Option<String>,
    custom_ns: Option<String>,
}

#[derive(Deserialize)]
struct PingGlobalParams {
    target: Option<String>,
    count: Option<u8>,
}

#[derive(Deserialize)]
struct MtrParams {
    target: String,
    count: Option<u8>,
}

#[derive(Deserialize)]
struct BlacklistParams {
    target: String,
}

#[derive(Deserialize)]
struct NmapParams {
    target: String,
    mode: Option<String>,
    ports: Option<String>,
}

#[derive(Deserialize)]
struct SslCheckParams {
    domain: String,
    port: Option<u16>,
}

#[derive(Deserialize)]
struct CsrPayload {
    csr: String,
}

#[derive(Deserialize)]
struct CertPayload {
    cert: String,
}

#[derive(Deserialize)]
struct MatchCsrPayload {
    cert: String,
    csr: String,
}

#[derive(Deserialize)]
struct MatchKeyPayload {
    cert_or_csr: String,
    private_key: String,
}

#[derive(Deserialize)]
struct GenerateCsrPayload {
    common_name: String,
    organization: String,
    organizational_unit: String,
    locality: String,
    state: String,
    country: String,
    email: String,
    key_bits: Option<u32>,
}

#[derive(Deserialize)]
struct ConvertPayload {
    cert_b64: String,
    from_format: String,
    to_format: String,
    private_key_b64: Option<String>,
    ca_b64: Option<String>,
    password: Option<String>,
}

#[derive(Serialize)]
struct MyIpResponse {
    ip: String,
    country: String,
    city: String,
    isp: String,
    asn: String,
    timezone: String,
    user_agent: String,
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(index_handler))
        // Domain & DNS
        .route("/api/whois", get(whois_handler))
        .route("/api/whois-bulk", post(whois_bulk_handler))
        .route("/api/tlds", get(tlds_handler))
        .route("/api/dig", get(dig_handler))
        .route("/api/dig-global", get(dig_global_handler))
        .route("/api/dns-history", get(dns_history_handler))
        // Network Tools
        .route("/api/ping-global", get(ping_global_handler))
        .route("/api/mtr", get(mtr_handler))
        .route("/api/blacklist", get(blacklist_handler))
        .route("/api/nmap", get(nmap_handler))
        .route("/api/myip", get(myip_handler))
        // SSL Tools
        .route("/api/check", get(ssl_check_handler))
        .route("/api/decode-csr", post(decode_csr_handler))
        .route("/api/decode-cert", post(decode_cert_handler))
        .route("/api/match-cert-csr", post(match_cert_csr_handler))
        .route("/api/match-key", post(match_key_handler))
        .route("/api/generate-csr", post(generate_csr_handler))
        .route("/api/convert", post(convert_handler))
        // File & Image Tools
        .route("/api/pdf-to-word", post(pdf_to_word_handler))
        .route("/api/convert-image", post(convert_image_handler))
        .layer(DefaultBodyLimit::max(50 * 1024 * 1024));

    let addr = SocketAddr::from(([127, 0, 0, 1], 3002));
    println!("Ubarampe All-in-One berjalan di http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn index_handler() -> (
    [(header::HeaderName, &'static str); 3],
    Html<&'static str>,
) {
    (
        [
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate, max-age=0"),
            (header::PRAGMA, "no-cache"),
            (header::EXPIRES, "0"),
        ],
        Html(include_str!("../static/index.html")),
    )
}

// --- Domain & DNS ---
async fn whois_handler(Query(params): Query<WhoisParams>) -> Json<whois::WhoisResult> {
    Json(whois::lookup_whois(&params.domain).await)
}

async fn whois_bulk_handler(Json(payload): Json<BulkWhoisPayload>) -> Json<BulkWhoisResponse> {
    let mut domains: Vec<String> = payload
        .domains
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut unique = Vec::new();
    for d in domains.drain(..) {
        if !unique.contains(&d) {
            unique.push(d);
        }
    }
    unique.truncate(50);

    let mut handles = Vec::new();
    for d in unique {
        handles.push(tokio::spawn(async move { whois::lookup_whois(&d).await }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }

    Json(BulkWhoisResponse { results })
}

async fn tlds_handler() -> Json<Vec<&'static str>> {
    Json(whois::SUPPORTED_TLDS.to_vec())
}

async fn dig_handler(Query(params): Query<DigParams>) -> Json<dig::DigResult> {
    let rtype = params.record_type.unwrap_or_else(|| "A".to_string());
    let resolver = params.resolver.unwrap_or_else(|| "8.8.8.8".to_string());
    Json(dig::run_dig(&params.domain, &rtype, &resolver).await)
}

async fn dig_global_handler(
    Query(params): Query<DigGlobalParams>,
) -> Json<dig::GlobalCheckResponse> {
    let rtype = params.record_type.unwrap_or_else(|| "A".to_string());
    Json(dig::check_global_ns(&params.domain, &rtype, params.custom_ns.as_deref()).await)
}

async fn dns_history_handler(
    Query(params): Query<WhoisParams>,
) -> Json<dns_history::DnsHistoryResponse> {
    Json(dns_history::fetch_dns_history(&params.domain).await)
}

// --- Network Tools ---
async fn ping_global_handler(
    Query(params): Query<PingGlobalParams>,
) -> Json<nettools::PingGlobalResponse> {
    Json(nettools::ping_global_nodes(params.target.as_deref(), params.count).await)
}

async fn mtr_handler(Query(params): Query<MtrParams>) -> Json<nettools::MtrResult> {
    Json(nettools::run_mtr(&params.target, params.count).await)
}

async fn blacklist_handler(
    Query(params): Query<BlacklistParams>,
) -> Json<nettools::BlacklistResult> {
    Json(nettools::check_blacklist(&params.target).await)
}

async fn nmap_handler(Query(params): Query<NmapParams>) -> Json<nettools::NmapResult> {
    let mode = params.mode.unwrap_or_else(|| "quick".to_string());
    Json(nettools::run_nmap(&params.target, &mode, params.ports.as_deref()).await)
}

async fn myip_handler(headers: HeaderMap) -> Json<MyIpResponse> {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();

    let mut res = MyIpResponse {
        ip: ip.clone(),
        country: "-".to_string(),
        city: "-".to_string(),
        isp: "-".to_string(),
        asn: "-".to_string(),
        timezone: "-".to_string(),
        user_agent,
    };

    if ip != "127.0.0.1" && ip != "::1" {
        let url = format!(
            "http://ip-api.com/json/{}?fields=status,country,city,isp,as,timezone",
            ip
        );
        if let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
        {
            if let Ok(r) = client.get(&url).send().await {
                if let Ok(json) = r.json::<serde_json::Value>().await {
                    if json.get("status").and_then(|s| s.as_str()) == Some("success") {
                        res.country = json.get("country").and_then(|v| v.as_str()).unwrap_or("-").to_string();
                        res.city = json.get("city").and_then(|v| v.as_str()).unwrap_or("-").to_string();
                        res.isp = json.get("isp").and_then(|v| v.as_str()).unwrap_or("-").to_string();
                        res.asn = json.get("as").and_then(|v| v.as_str()).unwrap_or("-").to_string();
                        res.timezone = json.get("timezone").and_then(|v| v.as_str()).unwrap_or("-").to_string();
                    }
                }
            }
        }
    }

    Json(res)
}

// --- SSL Tools ---
async fn ssl_check_handler(Query(params): Query<SslCheckParams>) -> Json<ssl_checker::SslResult> {
    let port = params.port.unwrap_or(443);
    Json(ssl_checker::check_domain_ssl(&params.domain, port).await)
}

async fn decode_csr_handler(Json(payload): Json<CsrPayload>) -> Json<ssl_tools::CsrResult> {
    Json(ssl_tools::decode_csr(&payload.csr))
}

async fn decode_cert_handler(Json(payload): Json<CertPayload>) -> Json<ssl_tools::CertDecodeResult> {
    Json(ssl_tools::decode_cert(&payload.cert))
}

async fn match_cert_csr_handler(
    Json(payload): Json<MatchCsrPayload>,
) -> Json<ssl_tools::MatchResult> {
    Json(ssl_tools::match_cert_and_csr(&payload.cert, &payload.csr))
}

async fn match_key_handler(
    Json(payload): Json<MatchKeyPayload>,
) -> Json<ssl_tools::MatchResult> {
    Json(ssl_tools::match_cert_and_key(
        &payload.cert_or_csr,
        &payload.private_key,
    ))
}

async fn generate_csr_handler(
    Json(payload): Json<GenerateCsrPayload>,
) -> Json<ssl_tools::GenerateCsrResult> {
    Json(ssl_tools::generate_csr_and_key(
        &payload.common_name,
        &payload.organization,
        &payload.organizational_unit,
        &payload.locality,
        &payload.state,
        &payload.country,
        &payload.email,
        payload.key_bits.unwrap_or(2048),
    ))
}

async fn convert_handler(Json(payload): Json<ConvertPayload>) -> Json<ssl_tools::ConvertResult> {
    Json(ssl_tools::convert_ssl(
        &payload.cert_b64,
        &payload.from_format,
        &payload.to_format,
        payload.private_key_b64.as_deref(),
        payload.ca_b64.as_deref(),
        payload.password.as_deref().unwrap_or(""),
    ))
}

// --- File & Image Tools ---
async fn pdf_to_word_handler(mut multipart: Multipart) -> Json<file_tools::FileConvertResponse> {
    while let Ok(Some(field)) = multipart.next_field().await {
        if let Some(filename) = field.file_name().map(|s| s.to_string()) {
            if let Ok(bytes) = field.bytes().await {
                return Json(file_tools::pdf_to_word(&filename, &bytes).await);
            }
        }
    }
    Json(file_tools::FileConvertResponse {
        ok: false,
        filename: String::new(),
        mime_type: String::new(),
        content_base64: String::new(),
        summary: String::new(),
        error: Some("Tidak ada file PDF yang diunggah.".to_string()),
    })
}

async fn convert_image_handler(mut multipart: Multipart) -> Json<file_tools::FileConvertResponse> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut format = "jpg".to_string();
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut watermark_text: Option<String> = None;
    let mut watermark_pos = "bottom-right".to_string();
    let mut watermark_opacity: u8 = 70;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(filename) = field.file_name().map(|s| s.to_string()) {
            if let Ok(bytes) = field.bytes().await {
                if !bytes.is_empty() {
                    files.push((filename, bytes.to_vec()));
                }
            }
        } else if let Ok(text) = field.text().await {
            match name.as_str() {
                "format" => format = text.trim().to_string(),
                "width" => width = text.trim().parse::<u32>().ok(),
                "height" => height = text.trim().parse::<u32>().ok(),
                "watermark_text" => {
                    let t = text.trim().to_string();
                    if !t.is_empty() {
                        watermark_text = Some(t);
                    }
                }
                "watermark_pos" => watermark_pos = text.trim().to_string(),
                "watermark_opacity" => {
                    watermark_opacity = text.trim().parse::<u8>().unwrap_or(70)
                }
                _ => {}
            }
        }
    }

    let res = tokio::task::spawn_blocking(move || {
        file_tools::process_images(
            files,
            &format,
            width,
            height,
            watermark_text.as_deref(),
            &watermark_pos,
            watermark_opacity,
        )
    })
    .await
    .unwrap_or_else(|e| file_tools::FileConvertResponse {
        ok: false,
        filename: String::new(),
        mime_type: String::new(),
        content_base64: String::new(),
        summary: String::new(),
        error: Some(format!("Task error: {}", e)),
    });

    Json(res)
}
