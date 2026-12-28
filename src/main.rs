mod dig;
mod nettools;
mod ssl_checker;
mod ssl_tools;
mod whois;

use axum::{
    extract::Query,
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
        // Network Tools
        .route("/api/ping-global", get(ping_global_handler))
        .route("/api/mtr", get(mtr_handler))
        .route("/api/blacklist", get(blacklist_handler))
        .route("/api/nmap", get(nmap_handler))
        // SSL Tools
        .route("/api/check", get(ssl_check_handler))
        .route("/api/decode-csr", post(decode_csr_handler))
        .route("/api/decode-cert", post(decode_cert_handler))
        .route("/api/match-cert-csr", post(match_cert_csr_handler))
        .route("/api/match-key", post(match_key_handler))
        .route("/api/generate-csr", post(generate_csr_handler))
        .route("/api/convert", post(convert_handler));

    let addr = SocketAddr::from(([127, 0, 0, 1], 3002));
    println!(
        "NetPulse All-in-One berjalan di http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn index_handler() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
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
