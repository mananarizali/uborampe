use serde::Serialize;
use std::time::Instant;
use tokio::process::Command;

#[derive(Serialize)]
pub struct PingNodeItem {
    pub geo: String,
    pub isp: String,
    pub target: String,
    pub loss: String,
    pub sent: String,
    pub last: String,
    pub avg: String,
    pub best: String,
    pub worst: String,
    pub stdev: String,
    pub ok: bool,
    pub chart: Vec<String>,
}

#[derive(Serialize)]
pub struct PingGlobalResponse {
    pub query: String,
    pub nodes: Vec<PingNodeItem>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct MtrHop {
    pub hop: usize,
    pub host: String,
    pub loss: String,
    pub sent: String,
    pub last: String,
    pub avg: String,
    pub best: String,
    pub worst: String,
    pub stdev: String,
}

#[derive(Serialize)]
pub struct MtrResult {
    pub target: String,
    pub hops: Vec<MtrHop>,
    pub raw_output: String,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct BlacklistItem {
    pub name: String,
    pub dnsbl: String,
    pub status: String,
    pub response_ip: String,
    pub reason: String,
    pub response_ms: u128,
}

#[derive(Serialize)]
pub struct BlacklistResult {
    pub target: String,
    pub resolved_ip: String,
    pub reversed_ip: String,
    pub total: usize,
    pub listed_count: usize,
    pub timeout_count: usize,
    pub items: Vec<BlacklistItem>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct NmapResult {
    pub target: String,
    pub mode: String,
    pub output: String,
    pub error: Option<String>,
}

fn clean_target(input: &str) -> String {
    input
        .trim()
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

/// 1. Ping paralel ke target user + daftar node internasional
pub async fn ping_global_nodes(custom_target: Option<&str>, count: Option<u8>) -> PingGlobalResponse {
    let ping_count = count.unwrap_or(4).clamp(1, 10);
    let custom = custom_target.map(clean_target).unwrap_or_default();

    let mut targets: Vec<(String, String, String)> = Vec::new();
    if !custom.is_empty() {
        targets.push(("Target Anda".into(), "Custom Input".into(), custom.clone()));
    }

    targets.extend(vec![
        ("USA, CA, Mountain View".into(), "Google DNS".into(), "8.8.8.8".into()),
        ("USA, CA, San Francisco".into(), "OpenDNS".into(), "208.67.222.222".into()),
        ("USA, CA, Berkeley".into(), "Quad9".into(), "9.9.9.9".into()),
        ("USA, TX, Dallas".into(), "Level3".into(), "4.2.2.2".into()),
        ("Canada, ON, Toronto".into(), "Canadian Shield".into(), "149.112.121.10".into()),
        ("Brazil, Sao Paulo".into(), "CleanBrowsing".into(), "185.228.168.9".into()),
        ("UK, London".into(), "Cloudflare".into(), "1.1.1.1".into()),
        ("France, Paris".into(), "FDN DNS".into(), "80.67.169.12".into()),
        ("Netherlands, Amsterdam".into(), "DNS0.eu".into(), "193.110.81.0".into()),
        ("Germany, Frankfurt".into(), "UncensoredDNS".into(), "91.239.100.100".into()),
        ("Switzerland, Zurich".into(), "Quad9 Sec".into(), "149.112.112.112".into()),
        ("Russia, Moscow".into(), "Yandex DNS".into(), "77.88.8.8".into()),
        ("Cyprus, Limassol".into(), "AdGuard DNS".into(), "94.140.14.14".into()),
        ("Singapore, SG".into(), "Cloudflare Sec".into(), "1.0.0.1".into()),
        ("Indonesia, Jakarta".into(), "Google Sec".into(), "8.8.4.4".into()),
        ("Australia, Sydney".into(), "OpenDNS Sec".into(), "208.67.220.220".into()),
    ]);

    let mut handles = Vec::new();
    for (geo, isp, target) in targets {
        let c = ping_count;
        handles.push(tokio::spawn(async move {
            let output = Command::new("ping")
                .arg("-c")
                .arg(c.to_string())
                .arg("-W")
                .arg("1")
                .arg(&target)
                .output()
                .await;

            match output {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let mut loss = "100%".to_string();
                    let mut sent = c.to_string();
                    let mut best = "-".to_string();
                    let mut avg = "-".to_string();
                    let mut worst = "-".to_string();
                    let mut stdev = "-".to_string();
                    let mut last = "-".to_string();
                    let mut chart = Vec::new();

                    for line in stdout.lines() {
                        if let Some(pos) = line.find("time=") {
                            let val_str = line[pos + 5..]
                                .split_whitespace()
                                .next()
                                .unwrap_or("0");
                            last = val_str.to_string();
                            if let Ok(ms) = val_str.parse::<f64>() {
                                if ms > 250.0 {
                                    chart.push("warn".to_string());
                                } else {
                                    chart.push("ok".to_string());
                                }
                            } else {
                                chart.push("ok".to_string());
                            }
                        } else if line.contains("packets transmitted") {
                            let parts: Vec<&str> = line.split(',').collect();
                            if let Some(p0) = parts.first() {
                                sent = p0.split_whitespace().next().unwrap_or(&sent).to_string();
                            }
                            if let Some(p2) = parts.iter().find(|p| p.contains("packet loss")) {
                                loss = p2
                                    .split_whitespace()
                                    .next()
                                    .unwrap_or("100%")
                                    .to_string();
                            }
                        } else if line.contains("rtt min/avg/max/mdev")
                            || line.contains("round-trip min/avg/max")
                        {
                            if let Some((_, rhs)) = line.split_once('=') {
                                let stats_part = rhs.trim().split_whitespace().next().unwrap_or("");
                                let vals: Vec<&str> = stats_part.split('/').collect();
                                if vals.len() >= 4 {
                                    best = vals[0].to_string();
                                    avg = vals[1].to_string();
                                    worst = vals[2].to_string();
                                    stdev = vals[3].to_string();
                                }
                            }
                        }
                    }

                    while chart.len() < c as usize {
                        chart.push("loss".to_string());
                    }

                    let ok = loss != "100%";
                    PingNodeItem {
                        geo,
                        isp,
                        target,
                        loss,
                        sent,
                        last,
                        avg,
                        best,
                        worst,
                        stdev,
                        ok,
                        chart,
                    }
                }
                Err(_) => PingNodeItem {
                    geo,
                    isp,
                    target,
                    loss: "100%".to_string(),
                    sent: c.to_string(),
                    last: "-".to_string(),
                    avg: "-".to_string(),
                    best: "-".to_string(),
                    worst: "-".to_string(),
                    stdev: "-".to_string(),
                    ok: false,
                    chart: vec!["loss".to_string(); c as usize],
                },
            }
        }));
    }

    let mut nodes = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            nodes.push(item);
        }
    }

    PingGlobalResponse {
        query: if custom.is_empty() {
            "Global Nodes".to_string()
        } else {
            custom
        },
        nodes,
        error: None,
    }
}

/// 2. Jalankan MTR saat tombol "show" diklik
pub async fn run_mtr(target: &str, count: Option<u8>) -> MtrResult {
    let clean = clean_target(target);
    if clean.is_empty() {
        return MtrResult {
            target: clean,
            hops: vec![],
            raw_output: String::new(),
            error: Some("IP atau domain tujuan tidak boleh kosong.".to_string()),
        };
    }

    let cycles = count.unwrap_or(5).clamp(1, 10);

    let output = Command::new("mtr")
        .arg("--report")
        .arg("--report-cycles")
        .arg(cycles.to_string())
        .arg("--no-dns")
        .arg("-w")
        .arg(&clean)
        .output()
        .await;

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if !out.status.success() && stdout.trim().is_empty() {
                return MtrResult {
                    target: clean,
                    hops: vec![],
                    raw_output: stdout,
                    error: Some(format!(
                        "MTR gagal (pastikan mtr-tiny terpasang): {}",
                        stderr.trim()
                    )),
                };
            }

            let mut hops = Vec::new();
            for line in stdout.lines() {
                let l = line.trim();
                if let Some((idx_part, rest)) = l.split_once(".|--") {
                    if let Ok(hop_num) = idx_part.trim().parse::<usize>() {
                        let cols: Vec<&str> = rest.split_whitespace().collect();
                        if cols.len() >= 8 {
                            hops.push(MtrHop {
                                hop: hop_num,
                                host: cols[0].to_string(),
                                loss: cols[1].to_string(),
                                sent: cols[2].to_string(),
                                last: cols[3].to_string(),
                                avg: cols[4].to_string(),
                                best: cols[5].to_string(),
                                worst: cols[6].to_string(),
                                stdev: cols[7].to_string(),
                            });
                        }
                    }
                }
            }

            MtrResult {
                target: clean,
                hops,
                raw_output: stdout,
                error: None,
            }
        }
        Err(e) => MtrResult {
            target: clean,
            hops: vec![],
            raw_output: String::new(),
            error: Some(format!(
                "Gagal menjalankan mtr (install dengan: sudo apt install -y mtr-tiny): {}",
                e
            )),
        },
    }
}

/// 3. Cek IP/Domain ke 28 DNSBL / Spam Filter populer
pub async fn check_blacklist(target: &str) -> BlacklistResult {
    let clean = clean_target(target);
    if clean.is_empty() {
        return BlacklistResult {
            target: clean,
            resolved_ip: String::new(),
            reversed_ip: String::new(),
            total: 0,
            listed_count: 0,
            timeout_count: 0,
            items: vec![],
            error: Some("IP atau domain tidak boleh kosong.".to_string()),
        };
    }

    let resolved_ip = if is_ipv4(&clean) {
        clean.clone()
    } else {
        let out = Command::new("dig")
            .arg(&clean)
            .arg("A")
            .arg("+short")
            .arg("+time=2")
            .arg("+tries=1")
            .output()
            .await;

        match out {
            Ok(o) => {
                let ip = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|s| s.trim())
                    .find(|s| is_ipv4(s))
                    .unwrap_or("")
                    .to_string();
                if ip.is_empty() {
                    return BlacklistResult {
                        target: clean,
                        resolved_ip: String::new(),
                        reversed_ip: String::new(),
                        total: 0,
                        listed_count: 0,
                        timeout_count: 0,
                        items: vec![],
                        error: Some("Gagal me-resolve domain ke IPv4.".to_string()),
                    };
                }
                ip
            }
            Err(e) => {
                return BlacklistResult {
                    target: clean,
                    resolved_ip: String::new(),
                    reversed_ip: String::new(),
                    total: 0,
                    listed_count: 0,
                    timeout_count: 0,
                    items: vec![],
                    error: Some(format!("Gagal menjalankan dig: {}", e)),
                };
            }
        }
    };

    let octets: Vec<&str> = resolved_ip.split('.').collect();
    let reversed_ip = format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0]);

    let dnsbls: Vec<(&str, &str)> = vec![
        ("SPAMHAUS ZEN", "zen.spamhaus.org"),
        ("SPAMHAUS SBL", "sbl.spamhaus.org"),
        ("SPAMHAUS XBL", "xbl.spamhaus.org"),
        ("SPAMHAUS PBL", "pbl.spamhaus.org"),
        ("BARRACUDA", "b.barracudacentral.org"),
        ("SPAMCOP", "bl.spamcop.net"),
        ("SORBS DNSBL", "dnsbl.sorbs.net"),
        ("SORBS SPAM", "spam.dnsbl.sorbs.net"),
        ("SORBS WEB", "web.dnsbl.sorbs.net"),
        ("BLOCKLIST.DE", "bl.blocklist.de"),
        ("DRONEBL", "dnsbl.dronebl.org"),
        ("BACKSCATTERER", "ips.backscatterer.org"),
        ("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
        ("UCEPROTECT L2", "dnsbl-2.uceprotect.net"),
        ("UCEPROTECT L3", "dnsbl-3.uceprotect.net"),
        ("PSBL", "psbl.surriel.com"),
        ("JUSTSPAM", "dnsbl.justspam.org"),
        ("NIXSPAM", "ix.dnsbl.manitu.net"),
        ("CYMRU BOGONS", "bogons.cymru.com"),
        ("DRMX", "drmx.org"),
        ("MAILSPIKE BL", "bl.mailspike.net"),
        ("MAILSPIKE Z", "z.mailspike.net"),
        ("INTERSERVER", "rbl.interserver.net"),
        ("SPAMRAT NOPTR", "noptr.spamrats.com"),
        ("SPAMRAT DYNA", "dyna.spamrats.com"),
        ("SPAMRAT SPAM", "spam.spamrats.com"),
        ("0SPAM", "0spam.fusionzero.com"),
        ("TRUNCATE", "truncate.gbudb.net"),
    ];

    let mut handles = Vec::new();
    for (name, zone) in dnsbls {
        let query = format!("{}.{}", reversed_ip, zone);
        let name_s = name.to_string();
        let zone_s = zone.to_string();
        handles.push(tokio::spawn(async move {
            let start = Instant::now();
            let a_out = Command::new("dig")
                .arg(&query)
                .arg("A")
                .arg("+short")
                .arg("+time=2")
                .arg("+tries=1")
                .output()
                .await;
            let elapsed = start.elapsed().as_millis();

            match a_out {
                Ok(out) if out.status.success() => {
                    let ans = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if ans.is_empty() {
                        BlacklistItem {
                            name: name_s,
                            dnsbl: zone_s,
                            status: "OK".to_string(),
                            response_ip: "-".to_string(),
                            reason: "-".to_string(),
                            response_ms: elapsed,
                        }
                    } else {
                        let txt_out = Command::new("dig")
                            .arg(&query)
                            .arg("TXT")
                            .arg("+short")
                            .arg("+time=2")
                            .arg("+tries=1")
                            .output()
                            .await;
                        let reason = match txt_out {
                            Ok(t) => String::from_utf8_lossy(&t.stdout)
                                .trim()
                                .trim_matches('"')
                                .to_string(),
                            Err(_) => String::new(),
                        };

                        BlacklistItem {
                            name: name_s,
                            dnsbl: zone_s,
                            status: "LISTED".to_string(),
                            response_ip: ans.replace('\n', ", "),
                            reason: if reason.is_empty() {
                                "Terdaftar di DNSBL".to_string()
                            } else {
                                reason
                            },
                            response_ms: elapsed,
                        }
                    }
                }
                _ => BlacklistItem {
                    name: name_s,
                    dnsbl: zone_s,
                    status: "TIMEOUT".to_string(),
                    response_ip: "-".to_string(),
                    reason: "Query timeout / tidak merespons".to_string(),
                    response_ms: elapsed,
                },
            }
        }));
    }

    let mut items = Vec::new();
    let mut listed_count = 0;
    let mut timeout_count = 0;

    for h in handles {
        if let Ok(item) = h.await {
            if item.status == "LISTED" {
                listed_count += 1;
            } else if item.status == "TIMEOUT" {
                timeout_count += 1;
            }
            items.push(item);
        }
    }

    let total = items.len();
    BlacklistResult {
        target: clean,
        resolved_ip,
        reversed_ip,
        total,
        listed_count,
        timeout_count,
        items,
        error: None,
    }
}

/// 4. Jalankan Nmap Port Scanner (mode aman & terukur)
pub async fn run_nmap(target: &str, mode: &str, ports: Option<&str>) -> NmapResult {
    let clean = clean_target(target);
    if clean.is_empty() {
        return NmapResult {
            target: clean,
            mode: mode.to_string(),
            output: String::new(),
            error: Some("IP atau domain tujuan tidak boleh kosong.".to_string()),
        };
    }

    if !clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return NmapResult {
            target: clean,
            mode: mode.to_string(),
            output: String::new(),
            error: Some("Karakter target tidak valid.".to_string()),
        };
    }

    let mut cmd = Command::new("nmap");
    cmd.arg("-Pn").arg("--host-timeout").arg("20s");

    match mode {
        "quick" => {
            cmd.arg("-F");
        }
        "version" => {
            cmd.arg("-sV").arg("--top-ports").arg("20");
        }
        "common" => {
            cmd.arg("-p").arg(
                "21,22,25,53,80,110,143,443,465,587,993,995,3306,5432,6379,8080,8443",
            );
        }
        "custom" => {
            let p = ports.unwrap_or("80,443").trim();
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '-') {
                return NmapResult {
                    target: clean,
                    mode: mode.to_string(),
                    output: String::new(),
                    error: Some(
                        "Format port custom tidak valid (contoh: 22,80,443 atau 8000-8010)."
                            .to_string(),
                    ),
                };
            }
            cmd.arg("-p").arg(p);
        }
        _ => {
            cmd.arg("-F");
        }
    }

    cmd.arg(&clean);

    match cmd.output().await {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if !out.status.success() && stdout.trim().is_empty() {
                NmapResult {
                    target: clean,
                    mode: mode.to_string(),
                    output: stdout,
                    error: Some(format!(
                        "Nmap gagal (pastikan nmap terpasang): {}",
                        stderr.trim()
                    )),
                }
            } else {
                NmapResult {
                    target: clean,
                    mode: mode.to_string(),
                    output: stdout,
                    error: None,
                }
            }
        }
        Err(e) => NmapResult {
            target: clean,
            mode: mode.to_string(),
            output: String::new(),
            error: Some(format!(
                "Gagal menjalankan nmap (install dengan: sudo apt install -y nmap): {}",
                e
            )),
        },
    }
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| p.parse::<u8>().is_ok())
}
