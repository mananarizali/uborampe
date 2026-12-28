use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Serialize)]
pub struct CertChainItem {
    pub role: String, // "Server" atau "Chain"
    pub common_name: String,
    pub organization: Option<String>,
    pub location: Option<String>,
    pub sans: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub serial_number: String,
    pub signature_algorithm: String,
    pub issuer: String,
}

#[derive(Serialize)]
pub struct SslResult {
    pub domain: String,
    pub ip_address: String,
    pub server_type: Option<String>,
    pub is_valid_date: bool,
    pub is_trusted: bool,
    pub hostname_matches: bool,
    pub issuer_org: String,
    pub days_remaining: i64,
    pub chain: Vec<CertChainItem>,
    pub error: Option<String>,
}

pub async fn check_domain_ssl(domain: &str, port: u16) -> SslResult {
    let clean_domain = domain
        .trim()
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(domain)
        .to_string();

    // Jalankan operasi blocking OpenSSL di thread terpisah Tokio
    tokio::task::spawn_blocking(move || inspect_ssl_blocking(&clean_domain, port))
        .await
        .unwrap_or_else(|e| error_result(domain.to_string(), format!("Task error: {}", e)))
}

fn inspect_ssl_blocking(clean_domain: &str, port: u16) -> SslResult {
    let addr_str = format!("{}:{}", clean_domain, port);
    let sockaddr = match addr_str.to_socket_addrs() {
        Ok(mut addrs) => match addrs.next() {
            Some(a) => a,
            None => return error_result(clean_domain.to_string(), "DNS tidak mengembalikan IP.".to_string()),
        },
        Err(e) => return error_result(clean_domain.to_string(), format!("Gagal resolve DNS: {}", e)),
    };

    let ip_address = sockaddr.ip().to_string();

    let mut builder = match SslConnector::builder(SslMethod::tls()) {
        Ok(b) => b,
        Err(e) => return error_result(clean_domain.to_string(), format!("TLS builder error: {}", e)),
    };

    // Nonaktifkan abort otomatis agar kita tetap bisa membaca chain meski self-signed/expired
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let tcp = match TcpStream::connect_timeout(&sockaddr, Duration::from_secs(7)) {
        Ok(s) => s,
        Err(e) => return error_result(clean_domain.to_string(), format!("Koneksi TCP gagal: {}", e)),
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

    let mut stream = match connector.connect(clean_domain, tcp) {
        Ok(s) => s,
        Err(e) => return error_result(clean_domain.to_string(), format!("TLS handshake gagal: {}", e)),
    };

    // 1. Cek hasil verifikasi trust chain dari OpenSSL
    let verify_result = stream.ssl().verify_result();
    let is_trusted = verify_result == openssl::x509::X509VerifyResult::OK;

    // 2. Ambil seluruh Certificate Chain (Server + Intermediate + Root jika dikirim)
    let mut chain = Vec::new();
    if let Some(peer_chain) = stream.ssl().peer_cert_chain() {
        for (idx, cert) in peer_chain.iter().enumerate() {
            let role = if idx == 0 { "Server" } else { "Chain" }.to_string();
            chain.push(parse_cert(cert, role));
        }
    }

    if chain.is_empty() {
        return error_result(clean_domain.to_string(), "Server tidak mengirim sertifikat.".to_string());
    }

    // 3. Ambil Server Type dari HTTP header "Server:"
    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: RustSSLChecker/1.0\r\nConnection: close\r\n\r\n",
        clean_domain
    );
    let mut server_type = None;
    if stream.write_all(req.as_bytes()).is_ok() {
        let mut resp_buf = [0u8; 2048];
        if let Ok(n) = stream.read(&mut resp_buf) {
            let resp_text = String::from_utf8_lossy(&resp_buf[..n]);
            for line in resp_text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("server") {
                        server_type = Some(v.trim().to_string());
                        break;
                    }
                }
            }
        }
    }

    // 4. Hitung sisa hari & validasi hostname dari sertifikat utama (index 0)
    let leaf = stream.ssl().peer_certificate().unwrap();
    let mut days_remaining = 0;
    let mut is_valid_date = false;
    if let Ok(now) = openssl::asn1::Asn1Time::days_from_now(0) {
        if let Ok(diff) = now.diff(leaf.not_after()) {
            days_remaining = diff.days as i64;
        }
        is_valid_date = leaf.not_before() <= now && now <= leaf.not_after();
    }

    let hostname_matches = check_hostname_match(clean_domain, &chain[0]);
    let issuer_org = leaf
        .issuer_name()
        .entries()
        .find(|e| e.object().nid().short_name().unwrap_or("") == "O")
        .and_then(|e| e.data().to_string().ok())
        .unwrap_or_else(|| chain[0].issuer.clone());

    SslResult {
        domain: clean_domain.to_string(),
        ip_address,
        server_type,
        is_valid_date,
        is_trusted,
        hostname_matches,
        issuer_org,
        days_remaining,
        chain,
        error: None,
    }
}

fn parse_cert(cert: &openssl::x509::X509Ref, role: String) -> CertChainItem {
    let common_name = get_name_entry(cert.subject_name(), "CN").unwrap_or_else(|| "-".to_string());
    let organization = get_name_entry(cert.subject_name(), "O");

    let city = get_name_entry(cert.subject_name(), "L");
    let state = get_name_entry(cert.subject_name(), "ST");
    let country = get_name_entry(cert.subject_name(), "C");
    let loc_parts: Vec<String> = [city, state, country].into_iter().flatten().collect();
    let location = if loc_parts.is_empty() {
        None
    } else {
        Some(loc_parts.join(", "))
    };

    let issuer = get_name_entry(cert.issuer_name(), "CN")
        .or_else(|| get_name_entry(cert.issuer_name(), "O"))
        .unwrap_or_else(|| "-".to_string());

    let sans: Vec<String> = cert
        .subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|n| n.dnsname().map(|d| d.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let serial_number = cert
        .serial_number()
        .to_bn()
        .and_then(|bn| bn.to_hex_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|_| "-".to_string());

    let signature_algorithm = cert
        .signature_algorithm()
        .object()
        .nid()
        .short_name()
        .unwrap_or("Unknown")
        .to_string();

    CertChainItem {
        role,
        common_name,
        organization,
        location,
        sans,
        valid_from: cert.not_before().to_string(),
        valid_until: cert.not_after().to_string(),
        serial_number,
        signature_algorithm,
        issuer,
    }
}

fn get_name_entry(name: &openssl::x509::X509NameRef, short_name: &str) -> Option<String> {
    name.entries()
        .find(|e| e.object().nid().short_name().unwrap_or("") == short_name)
        .and_then(|e| e.data().to_string().ok())
}

fn check_hostname_match(domain: &str, leaf: &CertChainItem) -> bool {
    let mut candidates = leaf.sans.clone();
    if leaf.common_name != "-" {
        candidates.push(leaf.common_name.clone());
    }
    candidates.iter().any(|pattern| {
        let p = pattern.to_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            domain.ends_with(suffix) && domain.len() > suffix.len()
        } else {
            p == domain
        }
    })
}

fn error_result(domain: String, msg: String) -> SslResult {
    SslResult {
        domain,
        ip_address: "-".to_string(),
        server_type: None,
        is_valid_date: false,
        is_trusted: false,
        hostname_matches: false,
        issuer_org: "-".to_string(),
        days_remaining: 0,
        chain: vec![],
        error: Some(msg),
    }
}
