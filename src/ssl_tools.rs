use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{HasPublic, PKey};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::x509::{X509NameBuilder, X509Req, X509ReqBuilder, X509};
use serde::Serialize;
use std::fs;
use std::process::Command;

#[derive(Serialize)]
pub struct CsrResult {
    pub subject: Vec<String>,
    pub public_key_algorithm: String,
    pub key_bits: u32,
    pub signature_algorithm: String,
    pub sans: Vec<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct CertDecodeResult {
    pub subject: Vec<String>,
    pub issuer: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub serial_number: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub key_bits: u32,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct MatchResult {
    pub is_match: bool,
    pub cert_public_key_hash: String,
    pub target_public_key_hash: String,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct GenerateCsrResult {
    pub csr_pem: String,
    pub private_key_pem: String,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct ConvertResult {
    pub filename: String,
    pub content_base64: String,
    pub content_pem: Option<String>,
    pub error: Option<String>,
}

/// 1. Decode CSR dalam format PEM
pub fn decode_csr(csr_pem: &str) -> CsrResult {
    let req = match X509Req::from_pem(csr_pem.as_bytes()) {
        Ok(r) => r,
        Err(e) => {
            return CsrResult {
                subject: vec![],
                public_key_algorithm: "-".to_string(),
                key_bits: 0,
                signature_algorithm: "-".to_string(),
                sans: vec![],
                error: Some(format!("Format CSR tidak valid: {}", e)),
            }
        }
    };

    let subject: Vec<String> = req
        .subject_name()
        .entries()
        .map(|entry| {
            let key = entry.object().nid().short_name().unwrap_or("Unknown");
            let val = entry.data().to_string().unwrap_or_default();
            format!("{} = {}", key, val)
        })
        .collect();

    let (pub_algo, key_bits) = match req.public_key() {
        Ok(pkey) => (format!("{:?}", pkey.id()), pkey.bits()),
        Err(_) => ("Unknown".to_string(), 0),
    };

    let mut sans = Vec::new();
    if let Ok(extensions) = req.extensions() {
        if !extensions.is_empty() {
            sans.push(format!("Ditemukan {} ekstensi pada CSR", extensions.len()));
        }
    }

    CsrResult {
        subject,
        public_key_algorithm: pub_algo,
        key_bits,
        signature_algorithm: "RSA/ECDSA (via CSR)".to_string(),
        sans,
        error: None,
    }
}

/// 2. Decode Certificate (.crt / PEM)
pub fn decode_cert(cert_pem: &str) -> CertDecodeResult {
    let cert = match X509::from_pem(cert_pem.as_bytes()) {
        Ok(c) => c,
        Err(e) => {
            return CertDecodeResult {
                subject: vec![],
                issuer: vec![],
                valid_from: "-".to_string(),
                valid_until: "-".to_string(),
                serial_number: "-".to_string(),
                signature_algorithm: "-".to_string(),
                public_key_algorithm: "-".to_string(),
                key_bits: 0,
                error: Some(format!("Format Certificate PEM tidak valid: {}", e)),
            }
        }
    };

    let subject: Vec<String> = cert
        .subject_name()
        .entries()
        .map(|entry| {
            let key = entry.object().nid().short_name().unwrap_or("Unknown");
            let val = entry.data().to_string().unwrap_or_default();
            format!("{} = {}", key, val)
        })
        .collect();

    let issuer: Vec<String> = cert
        .issuer_name()
        .entries()
        .map(|entry| {
            let key = entry.object().nid().short_name().unwrap_or("Unknown");
            let val = entry.data().to_string().unwrap_or_default();
            format!("{} = {}", key, val)
        })
        .collect();

    let valid_from = cert.not_before().to_string();
    let valid_until = cert.not_after().to_string();

    let serial_number = cert
        .serial_number()
        .to_bn()
        .and_then(|bn| bn.to_hex_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "-".to_string());

    let signature_algorithm = cert
        .signature_algorithm()
        .object()
        .nid()
        .short_name()
        .unwrap_or("Unknown")
        .to_string();

    let (public_key_algorithm, key_bits) = match cert.public_key() {
        Ok(pk) => (format!("{:?}", pk.id()), pk.bits()),
        Err(_) => ("Unknown".to_string(), 0),
    };

    CertDecodeResult {
        subject,
        issuer,
        valid_from,
        valid_until,
        serial_number,
        signature_algorithm,
        public_key_algorithm,
        key_bits,
        error: None,
    }
}

/// 3. Cek kecocokan Certificate (.crt) dengan CSR
pub fn match_cert_and_csr(cert_pem: &str, csr_pem: &str) -> MatchResult {
    let cert = match X509::from_pem(cert_pem.as_bytes()) {
        Ok(c) => c,
        Err(e) => return match_error(format!("Certificate PEM tidak valid: {}", e)),
    };

    let req = match X509Req::from_pem(csr_pem.as_bytes()) {
        Ok(r) => r,
        Err(e) => return match_error(format!("CSR PEM tidak valid: {}", e)),
    };

    let cert_pkey = match cert.public_key() {
        Ok(pk) => pk,
        Err(e) => return match_error(format!("Gagal membaca public key dari Certificate: {}", e)),
    };

    let csr_pkey = match req.public_key() {
        Ok(pk) => pk,
        Err(e) => return match_error(format!("Gagal membaca public key dari CSR: {}", e)),
    };

    compare_public_keys(
        &cert_pkey,
        &csr_pkey,
        "COCOK! Certificate sesuai dengan CSR.",
        "TIDAK COCOK! Certificate berbeda dengan CSR.",
    )
}

/// 4. Cek kecocokan Private Key dengan Certificate (.crt) atau CSR
pub fn match_cert_and_key(cert_or_csr_pem: &str, private_key_pem: &str) -> MatchResult {
    let pkey = match PKey::private_key_from_pem(private_key_pem.as_bytes()) {
        Ok(k) => k,
        Err(e) => return match_error(format!("Private key tidak valid: {}", e)),
    };

    let cert_pkey = if let Ok(cert) = X509::from_pem(cert_or_csr_pem.as_bytes()) {
        match cert.public_key() {
            Ok(pk) => pk,
            Err(e) => return match_error(format!("Gagal membaca public key dari CRT: {}", e)),
        }
    } else if let Ok(req) = X509Req::from_pem(cert_or_csr_pem.as_bytes()) {
        match req.public_key() {
            Ok(pk) => pk,
            Err(e) => return match_error(format!("Gagal membaca public key dari CSR: {}", e)),
        }
    } else {
        return match_error(
            "Input pertama bukan format PEM Certificate (.crt) maupun CSR yang valid.".to_string(),
        );
    };

    compare_public_keys(
        &cert_pkey,
        &pkey,
        "COCOK! Private key sesuai dengan Certificate/CSR.",
        "TIDAK COCOK! Private key berbeda dengan Certificate/CSR.",
    )
}

/// 5. Generate CSR dan Private Key (RSA)
pub fn generate_csr_and_key(
    common_name: &str,
    organization: &str,
    organizational_unit: &str,
    locality: &str,
    state: &str,
    country: &str,
    email: &str,
    key_bits: u32,
) -> GenerateCsrResult {
    let bits = if key_bits == 4096 { 4096 } else { 2048 };

    let rsa = match Rsa::generate(bits) {
        Ok(r) => r,
        Err(e) => return gen_error(format!("Gagal generate RSA key: {}", e)),
    };

    let pkey = match PKey::from_rsa(rsa) {
        Ok(pk) => pk,
        Err(e) => return gen_error(format!("Gagal membuat PKey: {}", e)),
    };

    let mut name_builder = match X509NameBuilder::new() {
        Ok(nb) => nb,
        Err(e) => return gen_error(format!("Gagal inisialisasi X509NameBuilder: {}", e)),
    };

    if !country.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("C", country.trim());
    }
    if !state.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("ST", state.trim());
    }
    if !locality.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("L", locality.trim());
    }
    if !organization.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("O", organization.trim());
    }
    if !organizational_unit.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("OU", organizational_unit.trim());
    }
    if !common_name.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("CN", common_name.trim());
    }
    if !email.trim().is_empty() {
        let _ = name_builder.append_entry_by_text("emailAddress", email.trim());
    }

    let name = name_builder.build();

    let mut req_builder = match X509ReqBuilder::new() {
        Ok(rb) => rb,
        Err(e) => return gen_error(format!("Gagal inisialisasi X509ReqBuilder: {}", e)),
    };

    if let Err(e) = req_builder.set_version(0) {
        return gen_error(format!("Gagal set versi CSR: {}", e));
    }
    if let Err(e) = req_builder.set_subject_name(&name) {
        return gen_error(format!("Gagal set subject name: {}", e));
    }
    if let Err(e) = req_builder.set_pubkey(&pkey) {
        return gen_error(format!("Gagal set public key: {}", e));
    }
    if let Err(e) = req_builder.sign(&pkey, MessageDigest::sha256()) {
        return gen_error(format!("Gagal menandatangani CSR: {}", e));
    }

    let req = req_builder.build();

    let csr_pem = match req.to_pem() {
        Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
        Err(e) => return gen_error(format!("Gagal ekspor CSR ke PEM: {}", e)),
    };

    let private_key_pem = match pkey.private_key_to_pem_pkcs8() {
        Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
        Err(e) => return gen_error(format!("Gagal ekspor Private Key ke PEM: {}", e)),
    };

    GenerateCsrResult {
        csr_pem,
        private_key_pem,
        error: None,
    }
}

/// 6. SSL Converter (PEM, DER, PKCS#7/P7B, PKCS#12/PFX)
pub fn convert_ssl(
    cert_b64: &str,
    from_format: &str,
    to_format: &str,
    private_key_b64: Option<&str>,
    ca_b64: Option<&str>,
    password: &str,
) -> ConvertResult {
    let cert_bytes = match BASE64.decode(cert_b64.trim()) {
        Ok(b) => b,
        Err(e) => return conv_error(format!("Gagal decode base64 file sertifikat: {}", e)),
    };

    let cert_opt: Option<X509>;
    let mut ca_chain: Vec<X509> = Vec::new();
    let mut key_opt: Option<PKey<openssl::pkey::Private>> = None;

    match from_format {
        "pem" => {
            let stack = match X509::stack_from_pem(&cert_bytes) {
                Ok(s) if !s.is_empty() => s,
                Ok(_) => {
                    return conv_error(
                        "Tidak ada sertifikat ditemukan dalam file PEM.".to_string(),
                    )
                }
                Err(e) => return conv_error(format!("Format PEM tidak valid: {}", e)),
            };
            let mut iter = stack.into_iter();
            cert_opt = iter.next();
            ca_chain.extend(iter);
        }
        "der" => match X509::from_der(&cert_bytes) {
            Ok(c) => cert_opt = Some(c),
            Err(e) => return conv_error(format!("Format DER tidak valid: {}", e)),
        },
        "p7b" => {
            // Ekstrak sertifikat dari P7B (PEM/DER) menggunakan openssl CLI
            match extract_certs_from_p7b(&cert_bytes) {
                Ok(pem_bytes) => {
                    let stack = match X509::stack_from_pem(&pem_bytes) {
                        Ok(s) if !s.is_empty() => s,
                        Ok(_) => {
                            return conv_error(
                                "Tidak ada sertifikat di dalam file PKCS#7/P7B.".to_string(),
                            )
                        }
                        Err(e) => return conv_error(format!("Gagal parse hasil P7B: {}", e)),
                    };
                    let mut iter = stack.into_iter();
                    cert_opt = iter.next();
                    ca_chain.extend(iter);
                }
                Err(e) => return conv_error(e),
            }
        }
        "pfx" => {
            let p12 = match Pkcs12::from_der(&cert_bytes) {
                Ok(p) => p,
                Err(e) => return conv_error(format!("Format PKCS#12/PFX tidak valid: {}", e)),
            };
            let parsed = match p12.parse2(password) {
                Ok(p) => p,
                Err(e) => return conv_error(format!("Gagal membuka PFX (cek password): {}", e)),
            };
            cert_opt = parsed.cert;
            key_opt = parsed.pkey;
            if let Some(chain) = parsed.ca {
                ca_chain.extend(chain.into_iter());
            }
        }
        _ => return conv_error("Format asal tidak didukung.".to_string()),
    }

    if let Some(k_b64) = private_key_b64 {
        if !k_b64.trim().is_empty() {
            let k_bytes = match BASE64.decode(k_b64.trim()) {
                Ok(b) => b,
                Err(e) => return conv_error(format!("Gagal decode base64 Private Key: {}", e)),
            };
            let pk = match PKey::private_key_from_pem(&k_bytes)
                .or_else(|_| PKey::private_key_from_der(&k_bytes))
            {
                Ok(k) => k,
                Err(e) => return conv_error(format!("Private Key tidak valid: {}", e)),
            };
            key_opt = Some(pk);
        }
    }

    if let Some(c_b64) = ca_b64 {
        if !c_b64.trim().is_empty() {
            let c_bytes = match BASE64.decode(c_b64.trim()) {
                Ok(b) => b,
                Err(e) => return conv_error(format!("Gagal decode base64 CA Bundle: {}", e)),
            };
            if let Ok(stack) = X509::stack_from_pem(&c_bytes) {
                ca_chain.extend(stack);
            } else if let Ok(c) = X509::from_der(&c_bytes) {
                ca_chain.push(c);
            }
        }
    }

    let cert = match cert_opt {
        Some(c) => c,
        None => return conv_error("Sertifikat utama tidak ditemukan.".to_string()),
    };

    match to_format {
        "pem" => {
            let mut out = Vec::new();
            if let Some(pk) = key_opt {
                if let Ok(k_pem) = pk.private_key_to_pem_pkcs8() {
                    out.extend_from_slice(&k_pem);
                }
            }
            if let Ok(c_pem) = cert.to_pem() {
                out.extend_from_slice(&c_pem);
            }
            for ca in ca_chain {
                if let Ok(ca_pem) = ca.to_pem() {
                    out.extend_from_slice(&ca_pem);
                }
            }
            let pem_str = String::from_utf8_lossy(&out).to_string();
            ConvertResult {
                filename: "certificate.pem".to_string(),
                content_base64: BASE64.encode(&out),
                content_pem: Some(pem_str),
                error: None,
            }
        }
        "der" => match cert.to_der() {
            Ok(der) => ConvertResult {
                filename: "certificate.der".to_string(),
                content_base64: BASE64.encode(&der),
                content_pem: None,
                error: None,
            },
            Err(e) => conv_error(format!("Gagal konversi ke DER: {}", e)),
        },
        "p7b" => match build_p7b_from_certs(&cert, &ca_chain) {
            Ok(pem_bytes) => {
                let pem_str = String::from_utf8_lossy(&pem_bytes).to_string();
                ConvertResult {
                    filename: "certificate.p7b".to_string(),
                    content_base64: BASE64.encode(&pem_bytes),
                    content_pem: Some(pem_str),
                    error: None,
                }
            }
            Err(e) => conv_error(e),
        },
        "pfx" => {
            let pk = match key_opt {
                Some(k) => k,
                None => {
                    return conv_error(
                        "Konversi ke PKCS#12/PFX membutuhkan Private Key.".to_string(),
                    )
                }
            };
            let mut builder = Pkcs12::builder();
            builder.name("certificate");
            builder.pkey(&pk);
            builder.cert(&cert);
            if !ca_chain.is_empty() {
                if let Ok(mut ca_stack) = Stack::<X509>::new() {
                    for ca in ca_chain {
                        let _ = ca_stack.push(ca);
                    }
                    builder.ca(ca_stack);
                }
            }
            match builder.build2(password) {
                Ok(p12) => match p12.to_der() {
                    Ok(der) => ConvertResult {
                        filename: "certificate.pfx".to_string(),
                        content_base64: BASE64.encode(&der),
                        content_pem: None,
                        error: None,
                    },
                    Err(e) => conv_error(format!("Gagal ekspor PFX ke DER: {}", e)),
                },
                Err(e) => conv_error(format!("Gagal membuat file PFX: {}", e)),
            }
        }
        _ => conv_error("Format tujuan tidak didukung.".to_string()),
    }
}

fn extract_certs_from_p7b(p7b_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let tmp_in = format!("/tmp/ssl_in_{}.p7b", std::process::id());
    fs::write(&tmp_in, p7b_bytes).map_err(|e| format!("Gagal tulis file sementara: {}", e))?;

    let is_pem = p7b_bytes.windows(10).any(|w| w == b"-----BEGIN");
    let mut cmd = Command::new("openssl");
    cmd.arg("pkcs7").arg("-print_certs").arg("-in").arg(&tmp_in);
    if !is_pem {
        cmd.arg("-inform").arg("DER");
    }

    let output = cmd.output();
    let _ = fs::remove_file(&tmp_in);

    match output {
        Ok(out) if out.status.success() => Ok(out.stdout),
        Ok(out) => Err(format!(
            "Gagal membaca file P7B: {}",
            String::from_utf8_lossy(&out.stderr)
        )),
        Err(e) => Err(format!("Gagal menjalankan openssl CLI: {}", e)),
    }
}

fn build_p7b_from_certs(cert: &X509, ca_chain: &[X509]) -> Result<Vec<u8>, String> {
    let mut pem_all = cert
        .to_pem()
        .map_err(|e| format!("Gagal ekspor cert ke PEM: {}", e))?;
    for ca in ca_chain {
        if let Ok(ca_pem) = ca.to_pem() {
            pem_all.extend_from_slice(&ca_pem);
        }
    }

    let tmp_in = format!("/tmp/ssl_p7b_in_{}.pem", std::process::id());
    fs::write(&tmp_in, &pem_all).map_err(|e| format!("Gagal tulis file sementara: {}", e))?;

    let output = Command::new("openssl")
        .args(["crl2pkcs7", "-nocrl", "-certfile", &tmp_in])
        .output();

    let _ = fs::remove_file(&tmp_in);

    match output {
        Ok(out) if out.status.success() => Ok(out.stdout),
        Ok(out) => Err(format!(
            "Gagal membuat file P7B: {}",
            String::from_utf8_lossy(&out.stderr)
        )),
        Err(e) => Err(format!("Gagal menjalankan openssl CLI: {}", e)),
    }
}

fn compare_public_keys<T, U>(
    pk_a: &PKey<T>,
    pk_b: &PKey<U>,
    ok_msg: &str,
    fail_msg: &str,
) -> MatchResult
where
    T: HasPublic,
    U: HasPublic,
{
    let der_a = pk_a.public_key_to_der().unwrap_or_default();
    let der_b = pk_b.public_key_to_der().unwrap_or_default();
    let is_match = pk_a.public_eq(pk_b);

    MatchResult {
        is_match,
        cert_public_key_hash: simple_sha256_hex(&der_a),
        target_public_key_hash: simple_sha256_hex(&der_b),
        message: if is_match { ok_msg } else { fail_msg }.to_string(),
        error: None,
    }
}

fn simple_sha256_hex(data: &[u8]) -> String {
    let digest = openssl::sha::sha256(data);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn match_error(msg: String) -> MatchResult {
    MatchResult {
        is_match: false,
        cert_public_key_hash: "-".to_string(),
        target_public_key_hash: "-".to_string(),
        message: "-".to_string(),
        error: Some(msg),
    }
}

fn gen_error(msg: String) -> GenerateCsrResult {
    GenerateCsrResult {
        csr_pem: String::new(),
        private_key_pem: String::new(),
        error: Some(msg),
    }
}

fn conv_error(msg: String) -> ConvertResult {
    ConvertResult {
        filename: String::new(),
        content_base64: String::new(),
        content_pem: None,
        error: Some(msg),
    }
}
