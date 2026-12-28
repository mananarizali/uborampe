use serde::Serialize;
use tokio::process::Command;

#[derive(Serialize)]
pub struct DigResult {
    pub domain: String,
    pub record_type: String,
    pub resolver: String,
    pub output: String,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct GlobalCheckItem {
    pub country: String,
    pub city: String,
    pub flag: String,
    pub name: String,
    pub server: String,
    pub lat: f64,
    pub lng: f64,
    pub result: String,
    pub ttl: String,
    pub ok: bool,
}

#[derive(Serialize)]
pub struct GlobalCheckResponse {
    pub domain: String,
    pub record_type: String,
    pub results: Vec<GlobalCheckItem>,
    pub error: Option<String>,
}

fn clean_domain(domain: &str) -> String {
    domain
        .trim()
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

pub async fn run_dig(domain: &str, record_type: &str, resolver: &str) -> DigResult {
    let clean = clean_domain(domain);

    if clean.is_empty() || !clean.contains('.') {
        return DigResult {
            domain: clean,
            record_type: record_type.to_string(),
            resolver: resolver.to_string(),
            output: String::new(),
            error: Some("Format domain tidak valid.".to_string()),
        };
    }

    let allowed_types = [
        "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "ANY",
    ];
    let rtype = record_type.trim().to_uppercase();
    let final_type = if allowed_types.contains(&rtype.as_str()) {
        rtype
    } else {
        "A".to_string()
    };

    let clean_resolver = resolver.trim();
    let mut cmd = Command::new("dig");
    cmd.arg("+noall").arg("+answer").arg("+comments").arg("+stats");

    if !clean_resolver.is_empty() && clean_resolver != "default" {
        cmd.arg(format!("@{}", clean_resolver));
    }

    cmd.arg(&clean).arg(&final_type);

    match cmd.output().await {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if out.status.success() {
                DigResult {
                    domain: clean,
                    record_type: final_type,
                    resolver: if clean_resolver.is_empty() || clean_resolver == "default" {
                        "System Default".to_string()
                    } else {
                        clean_resolver.to_string()
                    },
                    output: if stdout.trim().is_empty() {
                        "(Tidak ada record ditemukan)".to_string()
                    } else {
                        stdout
                    },
                    error: None,
                }
            } else {
                DigResult {
                    domain: clean,
                    record_type: final_type,
                    resolver: clean_resolver.to_string(),
                    output: stdout,
                    error: Some(format!("dig error: {}", stderr)),
                }
            }
        }
        Err(e) => DigResult {
            domain: clean,
            record_type: final_type,
            resolver: clean_resolver.to_string(),
            output: String::new(),
            error: Some(format!(
                "Gagal menjalankan perintah dig (pastikan dnsutils terpasang): {}",
                e
            )),
        },
    }
}

/// Pengecekan record + TTL: Custom/Auth NS di posisi paling atas, lalu resolver global
pub async fn check_global_ns(
    domain: &str,
    record_type: &str,
    custom_ns: Option<&str>,
) -> GlobalCheckResponse {
    let clean = clean_domain(domain);

    if clean.is_empty() || !clean.contains('.') {
        return GlobalCheckResponse {
            domain: clean,
            record_type: record_type.to_string(),
            results: vec![],
            error: Some("Format domain tidak valid.".to_string()),
        };
    }

    let allowed = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"];
    let rtype = record_type.trim().to_uppercase();
    let final_type = if allowed.contains(&rtype.as_str()) {
        rtype
    } else {
        "A".to_string()
    };

    let mut resolvers: Vec<(String, String, String, String, String, f64, f64)> = Vec::new();

    // 1. Masukkan Custom / Authoritative NS terlebih dahulu agar tampil di PALING ATAS
    if let Some(extra) = custom_ns {
        for ns in extra.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            resolvers.push((
                "Custom / Auth".into(),
                ns.to_string(),
                "🌐".into(),
                "Authoritative NS".into(),
                ns.to_string(),
                0.0,
                0.0,
            ));
        }
    }

    // 2. Baru masukkan resolver global
    resolvers.extend(vec![
        ("United States".into(), "Mountain View".into(), "🇺🇸".into(), "Google DNS".into(), "8.8.8.8".into(), 37.386, -122.083),
        ("United States".into(), "San Francisco".into(), "🇺🇸".into(), "OpenDNS".into(), "208.67.222.222".into(), 37.774, -122.419),
        ("United States".into(), "Berkeley".into(), "🇺🇸".into(), "Quad9".into(), "9.9.9.9".into(), 37.871, -122.273),
        ("United States".into(), "Dallas".into(), "🇺🇸".into(), "Level3".into(), "4.2.2.2".into(), 32.776, -96.797),
        ("Canada".into(), "Toronto".into(), "🇨🇦".into(), "Canadian Shield".into(), "149.112.121.10".into(), 43.653, -79.383),
        ("Brazil".into(), "São Paulo".into(), "🇧🇷".into(), "CleanBrowsing".into(), "185.228.168.9".into(), -23.550, -46.633),
        ("United Kingdom".into(), "London".into(), "🇬🇧".into(), "Cloudflare".into(), "1.1.1.1".into(), 51.507, -0.127),
        ("France".into(), "Paris".into(), "🇫🇷".into(), "FDN DNS".into(), "80.67.169.12".into(), 48.856, 2.352),
        ("Netherlands".into(), "Amsterdam".into(), "🇳🇱".into(), "DNS0.eu".into(), "193.110.81.0".into(), 52.367, 4.904),
        ("Germany".into(), "Frankfurt".into(), "🇩🇪".into(), "UncensoredDNS".into(), "91.239.100.100".into(), 50.110, 8.682),
        ("Switzerland".into(), "Zurich".into(), "🇨🇭".into(), "Quad9 Secondary".into(), "149.112.112.112".into(), 47.376, 8.541),
        ("Russia".into(), "Moscow".into(), "🇷🇺".into(), "Yandex DNS".into(), "77.88.8.8".into(), 55.755, 37.617),
        ("Cyprus".into(), "Limassol".into(), "🇨🇾".into(), "AdGuard DNS".into(), "94.140.14.14".into(), 34.707, 33.022),
        ("Singapore".into(), "Singapore".into(), "🇸🇬".into(), "Cloudflare Sec".into(), "1.0.0.1".into(), 1.352, 103.819),
        ("Indonesia".into(), "Jakarta".into(), "🇮🇩".into(), "Google Secondary".into(), "8.8.4.4".into(), -6.208, 106.845),
        ("Australia".into(), "Sydney".into(), "🇦🇺".into(), "OpenDNS Sec".into(), "208.67.220.220".into(), -33.868, 151.209),
    ]);

    let mut handles = Vec::new();
    for (country, city, flag, name, server, lat, lng) in resolvers {
        let d = clean.clone();
        let t = final_type.clone();
        handles.push(tokio::spawn(async move {
            let output = Command::new("dig")
                .arg(format!("@{}", server))
                .arg(&d)
                .arg(&t)
                .arg("+noall")
                .arg("+answer")
                .arg("+time=2")
                .arg("+tries=1")
                .output()
                .await;

            match output {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let mut values = Vec::new();
                    let mut ttl = "-".to_string();

                    for line in stdout.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with(';') {
                            continue;
                        }
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 5 {
                            if ttl == "-" {
                                ttl = format!("{}s", parts[1]);
                            }
                            values.push(parts[4..].join(" "));
                        }
                    }

                    GlobalCheckItem {
                        country,
                        city,
                        flag,
                        name,
                        server,
                        lat,
                        lng,
                        result: if values.is_empty() {
                            "(kosong)".to_string()
                        } else {
                            values.join("\n")
                        },
                        ttl,
                        ok: !values.is_empty(),
                    }
                }
                Ok(out) => GlobalCheckItem {
                    country,
                    city,
                    flag,
                    name,
                    server,
                    lat,
                    lng,
                    result: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ttl: "-".to_string(),
                    ok: false,
                },
                Err(e) => GlobalCheckItem {
                    country,
                    city,
                    flag,
                    name,
                    server,
                    lat,
                    lng,
                    result: format!("Error: {}", e),
                    ttl: "-".to_string(),
                    ok: false,
                },
            }
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }

    GlobalCheckResponse {
        domain: clean,
        record_type: final_type,
        results,
        error: None,
    }
}
