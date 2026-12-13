#![allow(dead_code)]

use crate::archive::{self, ArchiveProgress, ProgressStage};
use crate::compress::CompressionLevel;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use unarc_rs::error::ArchiveError;
use unarc_rs::unified::{ArchiveFormat, ArchiveOptions, UnifiedArchive};

static PREVIEW_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// 1. GENEL FORMAT MODELLERI VE OZETLER
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateFormat {
    Ugr,
    Zip,
    SevenZ,
    TarZst,
    TarGz,
    TarXz,
    TarBz2,
    Tar,
}

impl CreateFormat {
    pub const ALL: [CreateFormat; 8] = [
        CreateFormat::Ugr,
        CreateFormat::Zip,
        CreateFormat::SevenZ,
        CreateFormat::TarZst,
        CreateFormat::TarGz,
        CreateFormat::TarXz,
        CreateFormat::TarBz2,
        CreateFormat::Tar,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            CreateFormat::Ugr => "ugr",
            CreateFormat::Zip => "zip",
            CreateFormat::SevenZ => "7z",
            CreateFormat::TarZst => "tar.zst",
            CreateFormat::TarGz => "tar.gz",
            CreateFormat::TarXz => "tar.xz",
            CreateFormat::TarBz2 => "tar.bz2",
            CreateFormat::Tar => "tar",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CreateFormat::Ugr => "UGR v5 (.ugr) — Şifreli + Akıllı Sıkıştırma",
            CreateFormat::Zip => "ZIP (.zip) — Evrensel Uyumluluk",
            CreateFormat::SevenZ => "7-Zip (.7z) — Yüksek LZMA2 Sıkıştırma",
            CreateFormat::TarZst => "TAR + Zstd (.tar.zst) — Hızlı Zstd 1.6",
            CreateFormat::TarGz => "TAR + GZip (.tar.gz)",
            CreateFormat::TarXz => "TAR + XZ (.tar.xz)",
            CreateFormat::TarBz2 => "TAR + BZip2 (.tar.bz2)",
            CreateFormat::Tar => "TAR (.tar) — Sıkıştırmasız Paket",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            CreateFormat::Ugr => "UGR",
            CreateFormat::Zip => "ZIP",
            CreateFormat::SevenZ => "7Z",
            CreateFormat::TarZst => "TAR.ZST",
            CreateFormat::TarGz => "TAR.GZ",
            CreateFormat::TarXz => "TAR.XZ",
            CreateFormat::TarBz2 => "TAR.BZ2",
            CreateFormat::Tar => "TAR",
        }
    }

    pub fn supports_password(self) -> bool {
        matches!(
            self,
            CreateFormat::Ugr | CreateFormat::Zip | CreateFormat::SevenZ
        )
    }
}

#[derive(Clone, Debug)]
pub struct UnifiedEntry {
    pub path: String,
    pub is_dir: bool,
    pub orig_size: u64,
    pub comp_size: u64,
    pub method: String,
    pub encrypted: bool,
    pub modified: String,
}

#[derive(Clone, Debug)]
pub struct ArchiveMeta {
    pub format_name: String,
    pub archive_bytes: u64,
    pub needs_password: bool,
}

#[derive(Clone, Debug)]
pub struct ExtractSummary {
    pub file_count: u32,
    pub dir_count: u32,
    pub extracted_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct VerifySummary {
    pub file_count: u32,
    pub verified_bytes: u64,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct CreateSummary {
    pub file_count: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
}

// ============================================================================
// 2. UZANTI VE YOL YARDIMCILARI
// ============================================================================

pub fn is_ugr_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("ugr"))
        .unwrap_or(false)
}

pub fn is_supported_archive(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    is_ugr_file(path) || ArchiveFormat::from_path(path).is_some()
}

pub fn archive_stem(path: &Path) -> String {
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = fname.to_lowercase();
    for suffix in [
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.zst",
        ".tar.z",
    ] {
        if lower.ends_with(suffix) && fname.len() > suffix.len() {
            return fname[..fname.len() - suffix.len()].to_string();
        }
    }
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "arsiv".to_string())
}

pub fn replace_archive_extension(path: &Path, new_ext: &str) -> PathBuf {
    let parent = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let stem = archive_stem(path);
    parent.join(format!("{}.{}", stem, new_ext.trim_start_matches('.')))
}

fn normalize_entry_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_string()
}

fn map_unarc_error(err: ArchiveError) -> io::Error {
    match err {
        ArchiveError::Io(e) => e,
        ArchiveError::PasswordRequired { .. } | ArchiveError::EncryptionRequired { .. } => {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Bu arşiv parolalı! Açmak için parolayı gir.",
            )
        }
        ArchiveError::InvalidPassword { .. } => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Yanlış parola! Arşiv açılamadı.",
        ),
        other => {
            let msg = other.to_string();
            let low = msg.to_lowercase();
            if low.contains("password") || low.contains("encrypt") || low.contains("decrypt") {
                io::Error::new(io::ErrorKind::PermissionDenied, msg)
            } else {
                io::Error::new(io::ErrorKind::InvalidData, msg)
            }
        }
    }
}

fn open_unarc(
    path: &Path,
    password: Option<&str>,
    verify_crc: bool,
) -> io::Result<(ArchiveFormat, UnifiedArchive<BufReader<File>>)> {
    let format = ArchiveFormat::from_path(path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Desteklenmeyen arşiv biçimi: {}", path.display()),
        )
    })?;

    let mut opts = ArchiveOptions::new()
        .with_max_entry_size(None)
        .with_max_total_size(None)
        .with_verify_crc(verify_crc);
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        opts = opts.with_password(pw);
    }

    let mut arc = format
        .open_with_options(BufReader::new(File::open(path)?), opts)
        .map_err(map_unarc_error)?;

    if matches!(
        format,
        ArchiveFormat::Z
            | ArchiveFormat::Gz
            | ArchiveFormat::Bz2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zst
    ) {
        arc.set_single_file_name(archive_stem(path));
    }

    Ok((format, arc))
}

fn format_dos_time(dt: Option<unarc_rs::date_time::DosDateTime>) -> String {
    match dt {
        Some(t) if t.year() >= 1980 => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minute()
        ),
        _ => String::new(),
    }
}

// ============================================================================
// 3. LISTELEME (list_any)
// ============================================================================

pub fn list_any(path: &Path, password: Option<&str>) -> io::Result<(ArchiveMeta, Vec<UnifiedEntry>)> {
    let archive_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);

    if is_ugr_file(path) {
        let info = archive::peek_archive(path)?;
        if info.needs_password && password.filter(|s| !s.is_empty()).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Bu .ugr arşivi parolalı! Açmak için parolayı gir.",
            ));
        }
        let entries = archive::list_archive(path, password.filter(|s| !s.is_empty()))?
            .into_iter()
            .map(|e| UnifiedEntry {
                path: normalize_entry_path(&e.path),
                is_dir: e.is_dir,
                orig_size: e.orig_size,
                comp_size: e.comp_size,
                method: if e.is_dir {
                    "Klasör".to_string()
                } else if info.needs_password {
                    "UGR5 / Argon2id".to_string()
                } else {
                    "UGR5".to_string()
                },
                encrypted: info.needs_password,
                modified: String::new(),
            })
            .filter(|e| !e.path.is_empty())
            .collect();

        return Ok((
            ArchiveMeta {
                format_name: format!("UGR v{}", info.version),
                archive_bytes,
                needs_password: info.needs_password,
            },
            entries,
        ));
    }

    let (format, mut arc) = open_unarc(path, password, false)?;
    let mut entries = Vec::new();
    let mut any_encrypted = false;

    loop {
        let entry = match arc.next_entry() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(ArchiveError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(map_unarc_error(e)),
        };

        let is_dir = entry.is_directory();
        let norm = normalize_entry_path(entry.name());
        let encrypted = entry.is_encrypted();
        if encrypted {
            any_encrypted = true;
        }

        if !norm.is_empty() {
            entries.push(UnifiedEntry {
                path: norm,
                is_dir,
                orig_size: entry.original_size(),
                comp_size: entry.compressed_size(),
                method: if is_dir {
                    "Klasör".to_string()
                } else {
                    entry.compression_method().to_string()
                },
                encrypted,
                modified: format_dos_time(entry.modified_time()),
            });
        }

        if let Err(e) = arc.skip(&entry) {
            match &e {
                ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => break,
                _ => return Err(map_unarc_error(e)),
            }
        }
    }

    Ok((
        ArchiveMeta {
            format_name: format.name().to_string(),
            archive_bytes,
            needs_password: any_encrypted,
        },
        entries,
    ))
}

// ============================================================================
// 4. CIKARMA (extract_any + extract_single_to_temp)
// ============================================================================

fn matches_filter(entry_norm: &str, filter: &[String]) -> bool {
    for raw in filter {
        let f = normalize_entry_path(raw);
        if f.is_empty() {
            continue;
        }
        if entry_norm == f || entry_norm.starts_with(&format!("{}/", f)) {
            return true;
        }
    }
    false
}

fn copy_dir_filtered(src_root: &Path, cur: &Path, dest_root: &Path, filter: &[String]) -> io::Result<(u32, u32, u64)> {
    let mut files = 0u32;
    let mut dirs = 0u32;
    let mut bytes = 0u64;

    for item in fs::read_dir(cur)? {
        let item = item?;
        let p = item.path();
        let rel = p
            .strip_prefix(src_root)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let norm = normalize_entry_path(&rel.to_string_lossy());
        let matched = matches_filter(&norm, filter);

        if p.is_dir() {
            if matched {
                fs::create_dir_all(dest_root.join(rel))?;
                dirs += 1;
            }
            let (f, d, b) = copy_dir_filtered(src_root, &p, dest_root, filter)?;
            files += f;
            dirs += d;
            bytes += b;
        } else if matched {
            let out_p = dest_root.join(rel);
            if let Some(par) = out_p.parent() {
                fs::create_dir_all(par)?;
            }
            let copied = fs::copy(&p, &out_p)?;
            files += 1;
            bytes += copied;
        }
    }
    Ok((files, dirs, bytes))
}

pub fn extract_any<F>(
    path: &Path,
    dest_dir: &Path,
    password: Option<&str>,
    selected_filter: Option<&[String]>,
    mut on_progress: F,
) -> io::Result<ExtractSummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let pw_clean = password.filter(|s| !s.is_empty());

    if is_ugr_file(path) {
        if let Some(filter) = selected_filter.filter(|f| !f.is_empty()) {
            let seq = PREVIEW_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = std::env::temp_dir().join(format!("ugr_sel_{}_{}", std::process::id(), seq));
            let res = (|| -> io::Result<ExtractSummary> {
                archive::unpack_archive(path, &tmp, pw_clean, &mut on_progress)?;
                fs::create_dir_all(dest_dir)?;
                let (file_count, dir_count, extracted_bytes) =
                    copy_dir_filtered(&tmp, &tmp, dest_dir, filter)?;
                Ok(ExtractSummary {
                    file_count,
                    dir_count,
                    extracted_bytes,
                })
            })();
            let _ = fs::remove_dir_all(&tmp);
            return res;
        } else {
            let st = archive::unpack_archive(path, dest_dir, pw_clean, on_progress)?;
            return Ok(ExtractSummary {
                file_count: st.file_count,
                dir_count: st.dir_count,
                extracted_bytes: st.extracted_bytes,
            });
        }
    }

    // Toplam cikartilacak bayt hesabini hizli skip gecisiyle al
    let total_bytes: u64 = {
        let (_, mut scan_arc) = open_unarc(path, pw_clean, false)?;
        let mut sum = 0u64;
        loop {
            let entry = match scan_arc.next_entry() {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(ArchiveError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(map_unarc_error(e)),
            };
            let norm = normalize_entry_path(entry.name());
            let include = match selected_filter {
                Some(f) if !f.is_empty() => matches_filter(&norm, f),
                _ => true,
            };
            if include && !entry.is_directory() {
                sum = sum.saturating_add(entry.original_size());
            }
            if let Err(e) = scan_arc.skip(&entry) {
                if matches!(&e, ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof)
                {
                    break;
                }
                return Err(map_unarc_error(e));
            }
        }
        sum
    };

    fs::create_dir_all(dest_dir)?;
    let (_, mut arc) = open_unarc(path, pw_clean, true)?;
    let mut processed = 0u64;
    let mut file_count = 0u32;
    let mut dir_count = 0u32;

    loop {
        let entry = match arc.next_entry() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(ArchiveError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(map_unarc_error(e)),
        };

        let norm = normalize_entry_path(entry.name());
        if norm.is_empty() {
            let _ = arc.skip(&entry);
            continue;
        }

        let include = match selected_filter {
            Some(f) if !f.is_empty() => matches_filter(&norm, f),
            _ => true,
        };

        if !include {
            if let Err(e) = arc.skip(&entry) {
                if matches!(&e, ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof)
                {
                    break;
                }
                return Err(map_unarc_error(e));
            }
            continue;
        }

        let rel = archive::sanitize_archive_path(&norm)?;
        let out_path = dest_dir.join(&rel);

        if entry.is_directory() {
            fs::create_dir_all(&out_path)?;
            dir_count += 1;
            let _ = arc.skip(&entry);
            continue;
        }

        let pct = if total_bytes > 0 {
            ((processed as f64 / total_bytes as f64) * 100.0).min(99.9) as f32
        } else {
            50.0
        };
        if !on_progress(ArchiveProgress {
            stage: ProgressStage::Unpacking,
            percent: pct,
            processed_bytes: processed,
            total_bytes,
            current_item: norm.clone(),
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "İşlem kullanıcı tarafından iptal edildi.",
            ));
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let written = {
            let file = File::create(&out_path)?;
            let mut bw = BufWriter::new(file);
            match arc.read_to(&entry, &mut bw) {
                Ok(n) => {
                    bw.flush()?;
                    n
                }
                Err(e) => {
                    drop(bw);
                    let _ = fs::remove_file(&out_path);
                    return Err(map_unarc_error(e));
                }
            }
        };

        processed = processed.saturating_add(written.max(entry.original_size()));
        file_count += 1;
    }

    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Unpacking,
        percent: 100.0,
        processed_bytes: total_bytes,
        total_bytes,
        current_item: "Tamamlandı".to_string(),
    });

    Ok(ExtractSummary {
        file_count,
        dir_count,
        extracted_bytes: processed,
    })
}

pub fn extract_single_to_temp(
    archive_path: &Path,
    entry_path: &str,
    password: Option<&str>,
) -> io::Result<PathBuf> {
    let norm = normalize_entry_path(entry_path);
    let rel = archive::sanitize_archive_path(&norm)?;
    let seq = PREVIEW_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("ugr_preview_{}_{}", std::process::id(), seq));
    let filter = vec![norm];
    extract_any(archive_path, &tmp_dir, password, Some(&filter), |_| true)?;
    let target = tmp_dir.join(rel);
    if target.is_file() {
        Ok(target)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Önizlenecek dosya arşiv içinde bulunamadı.",
        ))
    }
}

// ============================================================================
// 5. BUTUNLUK DOGRULAMA (verify_any)
// ============================================================================

pub fn verify_any<F>(
    path: &Path,
    password: Option<&str>,
    mut on_progress: F,
) -> io::Result<VerifySummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let pw_clean = password.filter(|s| !s.is_empty());

    if is_ugr_file(path) {
        let st = archive::verify_archive(path, pw_clean, on_progress)?;
        return Ok(VerifySummary {
            file_count: st.file_count,
            verified_bytes: st.verified_bytes,
            detail: format!("{} blok BLAKE3-AEAD ile doğrulandı", st.block_count),
        });
    }

    let total_bytes: u64 = {
        let (_, mut scan_arc) = open_unarc(path, pw_clean, false)?;
        let mut sum = 0u64;
        loop {
            let entry = match scan_arc.next_entry() {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(ArchiveError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(map_unarc_error(e)),
            };
            if !entry.is_directory() {
                sum = sum.saturating_add(entry.original_size());
            }
            if let Err(e) = scan_arc.skip(&entry) {
                if matches!(&e, ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof)
                {
                    break;
                }
                return Err(map_unarc_error(e));
            }
        }
        sum
    };

    let (format, mut arc) = open_unarc(path, pw_clean, true)?;
    let mut verified = 0u64;
    let mut file_count = 0u32;

    loop {
        let entry = match arc.next_entry() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(ArchiveError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(map_unarc_error(e)),
        };

        if entry.is_directory() {
            let _ = arc.skip(&entry);
            continue;
        }

        let norm = normalize_entry_path(entry.name());
        let pct = if total_bytes > 0 {
            ((verified as f64 / total_bytes as f64) * 100.0).min(99.9) as f32
        } else {
            50.0
        };
        if !on_progress(ArchiveProgress {
            stage: ProgressStage::Verifying,
            percent: pct,
            processed_bytes: verified,
            total_bytes,
            current_item: norm,
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Doğrulama iptal edildi.",
            ));
        }

        let mut sink = io::sink();
        let n = arc.read_to(&entry, &mut sink).map_err(map_unarc_error)?;
        verified = verified.saturating_add(n.max(entry.original_size()));
        file_count += 1;
    }

    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Verifying,
        percent: 100.0,
        processed_bytes: total_bytes,
        total_bytes,
        current_item: "Tamamlandı".to_string(),
    });

    Ok(VerifySummary {
        file_count,
        verified_bytes: verified,
        detail: format!("{} CRC/akış doğrulaması başarılı", format.name()),
    })
}

// ============================================================================
// 6. COKLU FORMAT ARSIV OLUSTURMA (create_any)
// ============================================================================

struct WalkItem {
    disk_path: PathBuf,
    archive_path: String,
    is_dir: bool,
    size: u64,
}

fn collect_inputs_for_pack(inputs: &[PathBuf]) -> io::Result<(Vec<WalkItem>, u64)> {
    let mut out = Vec::new();
    let mut total = 0u64;

    for input in inputs {
        if !input.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Girdi bulunamadı: {}", input.display()),
            ));
        }
        let base_name = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Geçersiz yol"))?;

        if input.is_file() {
            let sz = fs::metadata(input)?.len();
            total = total.saturating_add(sz);
            out.push(WalkItem {
                disk_path: input.clone(),
                archive_path: base_name,
                is_dir: false,
                size: sz,
            });
        } else if input.is_dir() {
            walk_dir_recursive(input, &base_name, &mut out, &mut total)?;
        }
    }

    Ok((out, total))
}

fn walk_dir_recursive(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<WalkItem>,
    total: &mut u64,
) -> io::Result<()> {
    out.push(WalkItem {
        disk_path: dir.to_path_buf(),
        archive_path: prefix.to_string(),
        is_dir: true,
        size: 0,
    });

    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    children.sort();

    for child in children {
        let name = child
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let arc_path = format!("{}/{}", prefix, name);
        if child.is_dir() {
            walk_dir_recursive(&child, &arc_path, out, total)?;
        } else if child.is_file() {
            let sz = fs::metadata(&child)?.len();
            *total = total.saturating_add(sz);
            out.push(WalkItem {
                disk_path: child,
                archive_path: arc_path,
                is_dir: false,
                size: sz,
            });
        }
    }
    Ok(())
}

pub fn create_any<F>(
    out_path: &Path,
    format: CreateFormat,
    inputs: &[PathBuf],
    password: Option<&str>,
    level: CompressionLevel,
    mut on_progress: F,
) -> io::Result<CreateSummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let pw_clean = password.filter(|s| !s.is_empty());

    if format == CreateFormat::Ugr {
        let st = archive::pack_archive(out_path, inputs, pw_clean, level, on_progress)?;
        return Ok(CreateSummary {
            file_count: st.file_count,
            original_bytes: st.original_bytes,
            archive_bytes: st.archive_bytes,
        });
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let (items, total_bytes) = collect_inputs_for_pack(inputs)?;
    let res = match format {
        CreateFormat::Ugr => unreachable!(),
        CreateFormat::Zip => create_zip(out_path, &items, total_bytes, pw_clean, level, &mut on_progress),
        CreateFormat::SevenZ => create_7z(out_path, &items, total_bytes, pw_clean, level, &mut on_progress),
        CreateFormat::Tar
        | CreateFormat::TarGz
        | CreateFormat::TarBz2
        | CreateFormat::TarXz
        | CreateFormat::TarZst => create_tar_variant(out_path, format, &items, total_bytes, level, &mut on_progress),
    };

    if res.is_err() {
        let _ = fs::remove_file(out_path);
    }
    res
}

fn create_zip<F>(
    out_path: &Path,
    items: &[WalkItem],
    total_bytes: u64,
    password: Option<&str>,
    level: CompressionLevel,
    on_progress: &mut F,
) -> io::Result<CreateSummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let file = File::create(out_path)?;
    let mut zw = zip::ZipWriter::new(BufWriter::new(file));

    let mut base_opts = match level {
        CompressionLevel::Store => {
            zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
        }
        CompressionLevel::Fast => zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(1)),
        CompressionLevel::Normal => zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(6)),
        CompressionLevel::Max => zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9)),
    };
    if let Some(pw) = password {
        base_opts = base_opts.with_aes_encryption(zip::AesMode::Aes256, pw);
    }

    let mut processed = 0u64;
    let mut file_count = 0u32;
    let mut buf = vec![0u8; 256 * 1024];

    for item in items {
        let pct = if total_bytes > 0 {
            ((processed as f64 / total_bytes as f64) * 100.0).min(99.9) as f32
        } else {
            50.0
        };
        if !on_progress(ArchiveProgress {
            stage: ProgressStage::Packing,
            percent: pct,
            processed_bytes: processed,
            total_bytes,
            current_item: item.archive_path.clone(),
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Paketleme iptal edildi.",
            ));
        }

        if item.is_dir {
            let dir_name = format!("{}/", item.archive_path.trim_end_matches('/'));
            zw.add_directory(dir_name, base_opts)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        } else {
            let opts = if item.size >= 0xFFFF_FFFF {
                base_opts.large_file(true)
            } else {
                base_opts
            };
            zw.start_file(&item.archive_path, opts)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            let mut f = File::open(&item.disk_path)?;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                zw.write_all(&buf[..n])?;
                processed = processed.saturating_add(n as u64);
            }
            file_count += 1;
        }
    }

    let mut bw = zw
        .finish()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    bw.flush()?;
    drop(bw);

    let archive_bytes = fs::metadata(out_path)?.len();
    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Packing,
        percent: 100.0,
        processed_bytes: total_bytes,
        total_bytes,
        current_item: "Tamamlandı".to_string(),
    });

    Ok(CreateSummary {
        file_count,
        original_bytes: total_bytes,
        archive_bytes,
    })
}

fn create_7z<F>(
    out_path: &Path,
    items: &[WalkItem],
    total_bytes: u64,
    password: Option<&str>,
    level: CompressionLevel,
    on_progress: &mut F,
) -> io::Result<CreateSummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let mut writer = sevenz_rust2::ArchiveWriter::create(out_path)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let mut methods: Vec<sevenz_rust2::EncoderConfiguration> = Vec::new();
    if let Some(pw) = password {
        methods.push(sevenz_rust2::encoder_options::AesEncoderOptions::new(pw.into()).into());
        writer.set_encrypt_header(true);
    }
    let codec_cfg: sevenz_rust2::EncoderConfiguration = match level {
        CompressionLevel::Store => sevenz_rust2::EncoderMethod::COPY.into(),
        CompressionLevel::Fast => {
            sevenz_rust2::encoder_options::Lzma2Options::from_level(1).into()
        }
        CompressionLevel::Normal => {
            sevenz_rust2::encoder_options::Lzma2Options::from_level(5).into()
        }
        CompressionLevel::Max => {
            sevenz_rust2::encoder_options::Lzma2Options::from_level(9).into()
        }
    };
    methods.push(codec_cfg);
    writer.set_content_methods(methods);

    let mut processed = 0u64;
    let mut file_count = 0u32;

    for item in items {
        let pct = if total_bytes > 0 {
            ((processed as f64 / total_bytes as f64) * 100.0).min(99.9) as f32
        } else {
            50.0
        };
        if !on_progress(ArchiveProgress {
            stage: ProgressStage::Packing,
            percent: pct,
            processed_bytes: processed,
            total_bytes,
            current_item: item.archive_path.clone(),
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Paketleme iptal edildi.",
            ));
        }

        let entry = sevenz_rust2::ArchiveEntry::from_path(&item.disk_path, item.archive_path.clone());
        if item.is_dir {
            writer
                .push_archive_entry::<&[u8]>(entry, None)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        } else {
            let f = File::open(&item.disk_path)?;
            writer
                .push_archive_entry(entry, Some(BufReader::new(f)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            processed = processed.saturating_add(item.size);
            file_count += 1;
        }
    }

    writer
        .finish()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let archive_bytes = fs::metadata(out_path)?.len();
    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Packing,
        percent: 100.0,
        processed_bytes: total_bytes,
        total_bytes,
        current_item: "Tamamlandı".to_string(),
    });

    Ok(CreateSummary {
        file_count,
        original_bytes: total_bytes,
        archive_bytes,
    })
}

fn write_tar_entries<W: Write, F>(
    builder: &mut tar::Builder<W>,
    items: &[WalkItem],
    total_bytes: u64,
    on_progress: &mut F,
) -> io::Result<u32>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let mut processed = 0u64;
    let mut file_count = 0u32;

    for item in items {
        let pct = if total_bytes > 0 {
            ((processed as f64 / total_bytes as f64) * 100.0).min(99.9) as f32
        } else {
            50.0
        };
        if !on_progress(ArchiveProgress {
            stage: ProgressStage::Packing,
            percent: pct,
            processed_bytes: processed,
            total_bytes,
            current_item: item.archive_path.clone(),
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Paketleme iptal edildi.",
            ));
        }

        if item.is_dir {
            builder.append_dir(&item.archive_path, &item.disk_path)?;
        } else {
            let mut f = File::open(&item.disk_path)?;
            builder.append_file(&item.archive_path, &mut f)?;
            processed = processed.saturating_add(item.size);
            file_count += 1;
        }
    }

    builder.finish()?;
    Ok(file_count)
}

fn create_tar_variant<F>(
    out_path: &Path,
    format: CreateFormat,
    items: &[WalkItem],
    total_bytes: u64,
    level: CompressionLevel,
    on_progress: &mut F,
) -> io::Result<CreateSummary>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let out_file = BufWriter::new(File::create(out_path)?);
    let file_count = match format {
        CreateFormat::Tar => {
            let mut builder = tar::Builder::new(out_file);
            let count = write_tar_entries(&mut builder, items, total_bytes, on_progress)?;
            let mut inner = builder.into_inner()?;
            inner.flush()?;
            count
        }
        CreateFormat::TarGz => {
            let flvl = match level {
                CompressionLevel::Store => flate2::Compression::none(),
                CompressionLevel::Fast => flate2::Compression::fast(),
                CompressionLevel::Normal => flate2::Compression::default(),
                CompressionLevel::Max => flate2::Compression::best(),
            };
            let enc = flate2::write::GzEncoder::new(out_file, flvl);
            let mut builder = tar::Builder::new(enc);
            let count = write_tar_entries(&mut builder, items, total_bytes, on_progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
            count
        }
        CreateFormat::TarBz2 => {
            let blvl = match level {
                CompressionLevel::Store | CompressionLevel::Fast => bzip2::Compression::fast(),
                CompressionLevel::Normal => bzip2::Compression::default(),
                CompressionLevel::Max => bzip2::Compression::best(),
            };
            let enc = bzip2::write::BzEncoder::new(out_file, blvl);
            let mut builder = tar::Builder::new(enc);
            let count = write_tar_entries(&mut builder, items, total_bytes, on_progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
            count
        }
        CreateFormat::TarXz => {
            let preset = match level {
                CompressionLevel::Store => 0,
                CompressionLevel::Fast => 1,
                CompressionLevel::Normal => 4,
                CompressionLevel::Max => 7,
            };
            let enc = lzma_rust2::XzWriter::new(out_file, lzma_rust2::XzOptions::with_preset(preset))?;
            let mut builder = tar::Builder::new(enc);
            let count = write_tar_entries(&mut builder, items, total_bytes, on_progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
            count
        }
        CreateFormat::TarZst => {
            let zlvl_i32 = match level {
                CompressionLevel::Store => 1,
                CompressionLevel::Fast => 3,
                CompressionLevel::Normal => 9,
                CompressionLevel::Max => 16,
            };
            let lvl = mzstd::Level::try_from(zlvl_i32)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            let mut compressor =
                mzstd::Compressor::new(mzstd::EncoderConfig::default().with_level(lvl))
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
            let writer = compressor.writer(out_file, Default::default());
            let mut builder = tar::Builder::new(writer);
            let count = write_tar_entries(&mut builder, items, total_bytes, on_progress)?;
            let writer = builder.into_inner()?;
            let mut inner = writer
                .finish()
                .map_err(mzstd::io::FinishError::into_error)?;
            inner.flush()?;
            count
        }
        _ => unreachable!(),
    };

    let archive_bytes = fs::metadata(out_path)?.len();
    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Packing,
        percent: 100.0,
        processed_bytes: total_bytes,
        total_bytes,
        current_item: "Tamamlandı".to_string(),
    });

    Ok(CreateSummary {
        file_count,
        original_bytes: total_bytes,
        archive_bytes,
    })
}

// ============================================================================
// 7. BIRIM TESTLERI (UGR, ZIP, 7Z, TAR.GZ, TAR.ZST)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "ugr_fmt_test_{}_{}_{}",
                name,
                std::process::id(),
                PREVIEW_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_roundtrip_all_supported_write_formats() {
        let tmp = TempDir::new("all_fmts");
        let src = tmp.0.join("proje");
        fs::create_dir_all(src.join("alt")).unwrap();
        let text = b"WinRAR benzeri coklu format testi - Turkce: igusoc! ".repeat(200);
        let bin = vec![0xABu8; 4096];
        fs::write(src.join("not.txt"), &text).unwrap();
        fs::write(src.join("alt/veri.bin"), &bin).unwrap();

        for (fmt, pw) in [
            (CreateFormat::Ugr, Some("Parola123")),
            (CreateFormat::Zip, None),
            (CreateFormat::Zip, Some("ZipSifre!")),
            (CreateFormat::SevenZ, Some("7zSifre!")),
            (CreateFormat::TarGz, None),
            (CreateFormat::TarZst, None),
            (CreateFormat::TarXz, None),
            (CreateFormat::TarBz2, None),
            (CreateFormat::Tar, None),
        ] {
            let arc_path = tmp.0.join(format!(
                "arsiv_{}.{}",
                if pw.is_some() { "enc" } else { "plain" },
                fmt.extension()
            ));
            let created = create_any(
                &arc_path,
                fmt,
                &[src.clone()],
                pw,
                CompressionLevel::Normal,
                |_| true,
            )
            .unwrap();
            assert_eq!(created.file_count, 2, "Format: {:?}", fmt);
            assert!(is_supported_archive(&arc_path));

            let (_meta, entries) = list_any(&arc_path, pw).unwrap();
            assert!(entries.iter().any(|e| e.path == "proje/not.txt"));
            assert!(entries.iter().any(|e| e.path == "proje/alt/veri.bin"));

            let ver = verify_any(&arc_path, pw, |_| true).unwrap();
            assert_eq!(ver.file_count, 2);

            let out_dir = tmp.0.join(format!(
                "out_{}_{}",
                fmt.short_name(),
                if pw.is_some() { "enc" } else { "plain" }
            ));
            let ext = extract_any(&arc_path, &out_dir, pw, None, |_| true).unwrap();
            assert_eq!(ext.file_count, 2);
            assert_eq!(fs::read(out_dir.join("proje/not.txt")).unwrap(), text);
            assert_eq!(fs::read(out_dir.join("proje/alt/veri.bin")).unwrap(), bin);
        }
    }

    #[test]
    fn test_selective_extract_and_single_preview() {
        let tmp = TempDir::new("sel");
        let src = tmp.0.join("paket");
        fs::create_dir_all(src.join("a")).unwrap();
        fs::create_dir_all(src.join("b")).unwrap();
        fs::write(src.join("a/bir.txt"), b"Dosya Bir").unwrap();
        fs::write(src.join("b/iki.txt"), b"Dosya Iki").unwrap();

        let zip_path = tmp.0.join("secili.zip");
        create_any(
            &zip_path,
            CreateFormat::Zip,
            &[src],
            None,
            CompressionLevel::Fast,
            |_| true,
        )
        .unwrap();

        let out_sel = tmp.0.join("secilenler");
        let filter = vec!["paket/a".to_string()];
        let st = extract_any(&zip_path, &out_sel, None, Some(&filter), |_| true).unwrap();
        assert_eq!(st.file_count, 1);
        assert!(out_sel.join("paket/a/bir.txt").is_file());
        assert!(!out_sel.join("paket/b/iki.txt").exists());

        let preview = extract_single_to_temp(&zip_path, "paket/b/iki.txt", None).unwrap();
        assert_eq!(fs::read(&preview).unwrap(), b"Dosya Iki");
        if let Some(p) = preview.parent().and_then(|x| x.parent()).and_then(|x| x.parent()) {
            let _ = fs::remove_dir_all(p);
        }
    }
}
