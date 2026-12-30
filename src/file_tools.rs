use ab_glyph::{FontRef, PxScale};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use image::imageops::FilterType;
use image::{ImageFormat, Rgba};
use imageproc::drawing::draw_text_mut;
use serde::Serialize;
use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

#[derive(Serialize)]
pub struct FileConvertResponse {
    pub ok: bool,
    pub filename: String,
    pub mime_type: String,
    pub content_base64: String,
    pub summary: String,
    pub error: Option<String>,
}

fn temp_work_dir(prefix: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("uborampe_{}_{}", prefix, ts));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// 1. Convert PDF ke Word (.docx) via LibreOffice Writer
pub async fn pdf_to_word(orig_name: &str, pdf_bytes: &[u8]) -> FileConvertResponse {
    if pdf_bytes.is_empty() {
        return err_res("File PDF kosong.");
    }

    let work_dir = temp_work_dir("pdf2doc");
    let stem = PathBuf::from(orig_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect::<String>();

    let input_path = work_dir.join(format!("{}.pdf", stem));
    let output_path = work_dir.join(format!("{}.docx", stem));

    if let Err(e) = fs::write(&input_path, pdf_bytes) {
        let _ = fs::remove_dir_all(&work_dir);
        return err_res(&format!("Gagal menyimpan file sementara: {}", e));
    }

    let out = Command::new("soffice")
        .arg("--headless")
        .arg("--infilter=writer_pdf_import")
        .arg("--convert-to")
        .arg("docx")
        .arg("--outdir")
        .arg(&work_dir)
        .arg(&input_path)
        .output()
        .await;

    match out {
        Ok(res) if res.status.success() && output_path.exists() => {
            let docx_bytes = fs::read(&output_path).unwrap_or_default();
            let _ = fs::remove_dir_all(&work_dir);
            if docx_bytes.is_empty() {
                return err_res("Hasil konversi DOCX kosong.");
            }
            FileConvertResponse {
                ok: true,
                filename: format!("{}.docx", stem),
                mime_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    .to_string(),
                content_base64: B64.encode(&docx_bytes),
                summary: format!("Berhasil mengonversi {}.pdf menjadi {}.docx", stem, stem),
                error: None,
            }
        }
        Ok(res) => {
            let stderr = String::from_utf8_lossy(&res.stderr).to_string();
            let _ = fs::remove_dir_all(&work_dir);
            err_res(&format!("LibreOffice gagal mengonversi PDF: {}", stderr.trim()))
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&work_dir);
            err_res(&format!(
                "LibreOffice tidak ditemukan (install: sudo apt install -y libreoffice-writer): {}",
                e
            ))
        }
    }
}

/// 2. Convert, Resize & Watermark Image (1 file -> langsung gambar, >1 file -> ZIP)
pub fn process_images(
    files: Vec<(String, Vec<u8>)>,
    target_format: &str,
    max_width: Option<u32>,
    max_height: Option<u32>,
    watermark_text: Option<&str>,
    watermark_pos: &str,
    watermark_opacity: u8,
) -> FileConvertResponse {
    if files.is_empty() {
        return err_res("Pilih minimal 1 file gambar.");
    }

    let (img_fmt, ext, mime) = match target_format.to_lowercase().as_str() {
        "png" => (ImageFormat::Png, "png", "image/png"),
        "webp" => (ImageFormat::WebP, "webp", "image/webp"),
        _ => (ImageFormat::Jpeg, "jpg", "image/jpeg"),
    };

    let wm_text = watermark_text.unwrap_or("").trim().to_string();
    let font_bytes = if !wm_text.is_empty() {
        fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf").ok()
    } else {
        None
    };

    let mut processed: Vec<(String, Vec<u8>)> = Vec::new();

    for (idx, (orig_name, bytes)) in files.into_iter().enumerate() {
        let mut img = match image::load_from_memory(&bytes) {
            Ok(i) => i,
            Err(e) => {
                return err_res(&format!("Gagal membaca gambar '{}': {}", orig_name, e));
            }
        };

        if let (Some(w), Some(h)) = (max_width, max_height) {
            if w > 0 && h > 0 {
                img = img.resize(w, h, FilterType::Lanczos3);
            }
        } else if let Some(w) = max_width {
            if w > 0 && img.width() > w {
                let ratio = w as f32 / img.width() as f32;
                let new_h = ((img.height() as f32) * ratio).round() as u32;
                img = img.resize_exact(w, new_h.max(1), FilterType::Lanczos3);
            }
        }

        // Tambahkan Watermark Teks jika diisi
        if !wm_text.is_empty() {
            if let Some(ref fbytes) = font_bytes {
                if let Ok(font) = FontRef::try_from_slice(fbytes) {
                    let mut rgba = img.to_rgba8();
                    let (w, h) = (rgba.width(), rgba.height());
                    let font_size = (w.min(h) as f32 * 0.055).clamp(16.0, 96.0);
                    let scale = PxScale::from(font_size);

                    let est_w = (wm_text.chars().count() as f32 * font_size * 0.56) as i32;
                    let est_h = font_size as i32;
                    let pad = (w.min(h) as f32 * 0.03).max(12.0) as i32;

                    let (x, y) = match watermark_pos {
                        "top-left" => (pad, pad),
                        "top-right" => ((w as i32 - est_w - pad).max(pad), pad),
                        "bottom-left" => (pad, (h as i32 - est_h - pad).max(pad)),
                        "center" => (
                            ((w as i32 - est_w) / 2).max(0),
                            ((h as i32 - est_h) / 2).max(0),
                        ),
                        _ => (
                            (w as i32 - est_w - pad).max(pad),
                            (h as i32 - est_h - pad).max(pad),
                        ),
                    };

                    let alpha = ((watermark_opacity.clamp(10, 100) as f32 / 100.0) * 255.0) as u8;
                    draw_text_mut(
                        &mut rgba,
                        Rgba([0, 0, 0, (alpha / 2).max(40)]),
                        x + 2,
                        y + 2,
                        scale,
                        &font,
                        &wm_text,
                    );
                    draw_text_mut(
                        &mut rgba,
                        Rgba([255, 255, 255, alpha]),
                        x,
                        y,
                        scale,
                        &font,
                        &wm_text,
                    );
                    img = image::DynamicImage::ImageRgba8(rgba);
                }
            }
        }

        let mut buf = Cursor::new(Vec::new());
        let write_res = if img_fmt == ImageFormat::Jpeg {
            img.to_rgb8().write_to(&mut buf, ImageFormat::Jpeg)
        } else {
            img.write_to(&mut buf, img_fmt)
        };

        if let Err(e) = write_res {
            return err_res(&format!("Gagal encoding gambar '{}': {}", orig_name, e));
        }

        let stem = PathBuf::from(&orig_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect::<String>();

        let out_name = if processed.iter().any(|(n, _)| n == &format!("{}.{}", stem, ext)) {
            format!("{}_{}.{}", stem, idx + 1, ext)
        } else {
            format!("{}.{}", stem, ext)
        };

        processed.push((out_name, buf.into_inner()));
    }

    let wm_note = if !wm_text.is_empty() {
        format!(" + watermark \"{}\"", wm_text)
    } else {
        String::new()
    };

    if processed.len() == 1 {
        let (fname, data) = processed.remove(0);
        return FileConvertResponse {
            ok: true,
            filename: fname.clone(),
            mime_type: mime.to_string(),
            content_base64: B64.encode(&data),
            summary: format!("1 gambar selesai diproses ({}){}", fname, wm_note),
            error: None,
        };
    }

    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut zip_buf);
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (fname, data) in &processed {
            if zip.start_file(fname, options).is_ok() {
                let _ = zip.write_all(data);
            }
        }
        let _ = zip.finish();
    }

    let zip_bytes = zip_buf.into_inner();
    FileConvertResponse {
        ok: true,
        filename: format!("uborampe_images_{}.zip", ext),
        mime_type: "application/zip".to_string(),
        content_base64: B64.encode(&zip_bytes),
        summary: format!(
            "{} gambar selesai diproses ke format {}{} (dikemas dalam ZIP)",
            processed.len(),
            ext.to_uppercase(),
            wm_note
        ),
        error: None,
    }
}

fn err_res(msg: &str) -> FileConvertResponse {
    FileConvertResponse {
        ok: false,
        filename: String::new(),
        mime_type: String::new(),
        content_base64: String::new(),
        summary: String::new(),
        error: Some(msg.to_string()),
    }
}
