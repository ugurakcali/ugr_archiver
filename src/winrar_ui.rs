use crate::archive::{ArchiveProgress, ProgressStage};
use crate::compress::CompressionLevel;
use crate::dialogs;
use crate::formats::{self, ArchiveMeta, CreateFormat, UnifiedEntry};
use crate::shell::{self, UserSettings};
use crate::LaunchMode;
use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ============================================================================
// 1. IPC (COKLU EXPLORER SECIMLERINI TEK ARSIVDE BIRLESTIRME)
// ============================================================================

#[allow(non_snake_case)]
mod ipc_win32 {
    use std::ffi::c_void;

    pub type HANDLE = *mut c_void;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateMutexW(
            lpMutexAttributes: *const c_void,
            bInitialOwner: i32,
            lpName: *const u16,
        ) -> HANDLE;
        pub fn OpenMutexW(dwDesiredAccess: u32, bInheritHandle: i32, lpName: *const u16)
            -> HANDLE;
        pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: u32) -> u32;
        pub fn ReleaseMutex(hMutex: HANDLE) -> i32;
        pub fn CloseHandle(hObject: HANDLE) -> i32;
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ipc_inbox_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("UGR");
    let _ = fs::create_dir_all(&dir);
    dir.join("ipc_inbox.txt")
}

fn encode_ipc_line(mode: &LaunchMode) -> Option<String> {
    let (tag, paths): (&str, Vec<&PathBuf>) = match mode {
        LaunchMode::Normal => return None,
        LaunchMode::OpenArchive(p) => ("OPEN", vec![p]),
        LaunchMode::PackUi(ps) => ("PACKUI", ps.iter().collect()),
        LaunchMode::QuickPack {
            inputs,
            format,
            level,
        } => {
            let t = match (format, level) {
                (CreateFormat::Zip, _) => "QZIP",
                (CreateFormat::Ugr, CompressionLevel::Max) => "QMAX",
                _ => "QPACK",
            };
            (t, inputs.iter().collect())
        }
        LaunchMode::ExtractHere(p) => ("EHERE", vec![p]),
        LaunchMode::ExtractFolder(p) => ("EFOLD", vec![p]),
        LaunchMode::VerifyArchive(p) => ("VERIFY", vec![p]),
    };
    let mut parts = vec![tag.to_string()];
    for p in paths {
        parts.push(p.to_string_lossy().replace('\t', " "));
    }
    Some(parts.join("\t"))
}

fn decode_ipc_line(line: &str) -> Option<LaunchMode> {
    let mut cols = line.split('\t');
    let tag = cols.next()?;
    let paths: Vec<PathBuf> = cols
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();
    if paths.is_empty() {
        return None;
    }
    match tag {
        "OPEN" => Some(LaunchMode::OpenArchive(paths.into_iter().next()?)),
        "PACKUI" => Some(LaunchMode::PackUi(paths)),
        "QPACK" => Some(LaunchMode::QuickPack {
            inputs: paths,
            format: CreateFormat::Ugr,
            level: CompressionLevel::Normal,
        }),
        "QMAX" => Some(LaunchMode::QuickPack {
            inputs: paths,
            format: CreateFormat::Ugr,
            level: CompressionLevel::Max,
        }),
        "QZIP" => Some(LaunchMode::QuickPack {
            inputs: paths,
            format: CreateFormat::Zip,
            level: CompressionLevel::Normal,
        }),
        "EHERE" => Some(LaunchMode::ExtractHere(paths.into_iter().next()?)),
        "EFOLD" => Some(LaunchMode::ExtractFolder(paths.into_iter().next()?)),
        "VERIFY" => Some(LaunchMode::VerifyArchive(paths.into_iter().next()?)),
        _ => None,
    }
}

fn try_forward_to_running_instance(mode: &LaunchMode) -> bool {
    let Some(line) = encode_ipc_line(mode) else {
        return false;
    };
    unsafe {
        let run_name = to_wide("Local\\UGRArchiver_Running_v6");
        let h_run = ipc_win32::OpenMutexW(ipc_win32::SYNCHRONIZE, 0, run_name.as_ptr());
        if h_run.is_null() {
            return false;
        }
        ipc_win32::CloseHandle(h_run);

        let mtx_name = to_wide("Local\\UGRArchiver_IPC_v6");
        let h_mtx = ipc_win32::CreateMutexW(ptr::null(), 0, mtx_name.as_ptr());
        if !h_mtx.is_null() {
            ipc_win32::WaitForSingleObject(h_mtx, 3000);
        }
        let ok = OpenOptions::new()
            .create(true)
            .append(true)
            .open(ipc_inbox_path())
            .and_then(|mut f| writeln!(f, "{}", line))
            .is_ok();
        if !h_mtx.is_null() {
            ipc_win32::ReleaseMutex(h_mtx);
            ipc_win32::CloseHandle(h_mtx);
        }
        ok
    }
}

fn drain_ipc_inbox() -> Vec<LaunchMode> {
    let inbox = ipc_inbox_path();
    if !inbox.exists() {
        return Vec::new();
    }
    unsafe {
        let mtx_name = to_wide("Local\\UGRArchiver_IPC_v6");
        let h_mtx = ipc_win32::CreateMutexW(ptr::null(), 0, mtx_name.as_ptr());
        if !h_mtx.is_null() {
            ipc_win32::WaitForSingleObject(h_mtx, 1000);
        }
        let mut modes = Vec::new();
        if let Ok(file) = fs::File::open(&inbox) {
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if let Some(m) = decode_ipc_line(line.trim()) {
                    modes.push(m);
                }
            }
            let _ = fs::remove_file(&inbox);
        }
        if !h_mtx.is_null() {
            ipc_win32::ReleaseMutex(h_mtx);
            ipc_win32::CloseHandle(h_mtx);
        }
        modes
    }
}

struct RunningGuard(ipc_win32::HANDLE);
impl Drop for RunningGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ipc_win32::CloseHandle(self.0);
            }
        }
    }
}

// ============================================================================
// 2. IKON, FONT VE YARDIMCI BILGISAYAR / FORMAT ISLEVLERI
// ============================================================================

fn load_app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../ugr_icon.ico");
    if bytes.len() < 6 {
        return None;
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let mut best: Option<(u32, usize, usize)> = None;
    for i in 0..count {
        let off = 6 + i * 16;
        if off + 16 > bytes.len() {
            break;
        }
        let w = if bytes[off] == 0 {
            256u32
        } else {
            bytes[off] as u32
        };
        let sz = u32::from_le_bytes([
            bytes[off + 8],
            bytes[off + 9],
            bytes[off + 10],
            bytes[off + 11],
        ]) as usize;
        let img_off = u32::from_le_bytes([
            bytes[off + 12],
            bytes[off + 13],
            bytes[off + 14],
            bytes[off + 15],
        ]) as usize;
        if img_off + sz <= bytes.len() {
            if best.map(|b| w > b.0).unwrap_or(true) {
                best = Some((w, img_off, sz));
            }
        }
    }
    let (w, img_off, sz) = best?;
    let slice = &bytes[img_off..img_off + sz];
    if slice.starts_with(&[0x89, b'P', b'N', b'G']) {
        return eframe::icon_data::from_png_bytes(slice).ok();
    }
    if slice.len() < 40 {
        return None;
    }
    let hdr_size = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    let bpp = u16::from_le_bytes([slice[14], slice[15]]);
    if bpp != 32 {
        return None;
    }
    let width = w;
    let height = w;
    let pixel_bytes = (width * height * 4) as usize;
    if hdr_size + pixel_bytes > slice.len() {
        return None;
    }
    let src = &slice[hdr_size..hdr_size + pixel_bytes];
    let mut rgba = vec![0u8; pixel_bytes];
    for y in 0..height as usize {
        let src_row = (height as usize - 1 - y) * (width as usize) * 4;
        let dst_row = y * (width as usize) * 4;
        for x in 0..width as usize {
            let si = src_row + x * 4;
            let di = dst_row + x * 4;
            rgba[di] = src[si + 2];
            rgba[di + 1] = src[si + 1];
            rgba[di + 2] = src[si];
            rgba[di + 3] = src[si + 3];
        }
    }
    Some(egui::IconData {
        rgba,
        width,
        height,
    })
}

fn setup_turkish_fonts(ctx: &egui::Context) {
    let font_path = Path::new("C:\\Windows\\Fonts\\segoeui.ttf");
    if let Ok(data) = fs::read(font_path) {
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            "segoe_ui".to_owned(),
            Arc::new(egui::FontData::from_owned(data)),
        );
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_ui".to_owned());
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .push("segoe_ui".to_owned());
        ctx.set_fonts(fonts);
    }
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn format_sys_time(t: std::time::SystemTime) -> String {
    let Ok(dur) = t.duration_since(std::time::UNIX_EPOCH) else {
        return String::new();
    };
    let secs = dur.as_secs() as i64 + 3 * 3600; // yerel UTC+3 yaklasik
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", yr, m, d, hh, mm)
}

fn default_start_dir() -> PathBuf {
    if let Some(up) = std::env::var_os("USERPROFILE") {
        let p = PathBuf::from(up);
        let desktop = p.join("Desktop");
        if desktop.is_dir() {
            return desktop;
        }
        if p.is_dir() {
            return p;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"))
}

fn list_windows_drives() -> Vec<PathBuf> {
    let mut drives = Vec::new();
    for ch in b'A'..=b'Z' {
        let p = PathBuf::from(format!("{}:\\", ch as char));
        if p.exists() {
            drives.push(p);
        }
    }
    drives
}

fn quick_places() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Some(up) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(up);
        for (lbl, sub) in [
            ("Masaüstü", "Desktop"),
            ("İndirilenler", "Downloads"),
            ("Belgeler", "Documents"),
        ] {
            let p = home.join(sub);
            if p.is_dir() {
                out.push((lbl.to_string(), p));
            }
        }
        if home.is_dir() {
            out.push(("Kullanıcı".to_string(), home));
        }
    }
    out
}

fn common_parent_dir(paths: &[PathBuf]) -> Option<PathBuf> {
    let first_parent = paths.first()?.parent()?.to_path_buf();
    let mut best = first_parent;
    for p in paths.iter().skip(1) {
        let parent = p.parent()?;
        while !parent.starts_with(&best) {
            if !best.pop() {
                return None;
            }
        }
    }
    Some(best)
}

fn compute_smart_archive_dest(inputs: &[PathBuf], fmt: CreateFormat) -> PathBuf {
    let ext = fmt.extension();
    if inputs.len() == 1 {
        let p = &inputs[0];
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(default_start_dir);
        let base = if p.is_dir() {
            p.file_name().map(|n| n.to_string_lossy().into_owned())
        } else {
            p.file_stem()
                .or_else(|| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        }
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "arsiv".to_string());
        parent.join(format!("{}.{}", base, ext))
    } else if !inputs.is_empty() {
        let parent = common_parent_dir(inputs)
            .or_else(|| inputs[0].parent().map(Path::to_path_buf))
            .unwrap_or_else(default_start_dir);
        let name = parent
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "arsiv".to_string());
        parent.join(format!("{}.{}", name, ext))
    } else {
        default_start_dir().join(format!("arsiv.{}", ext))
    }
}

fn make_unique_path(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let parent = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let stem = formats::archive_stem(&path);
    let full_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let suffix = full_name
        .strip_prefix(&stem)
        .unwrap_or(".ugr")
        .trim_start_matches('.');
    for idx in 2..1000 {
        let candidate = parent.join(format!("{} ({}).{}", stem, idx, suffix));
        if !candidate.exists() {
            return candidate;
        }
    }
    path
}

// ============================================================================
// 3. TABLO SATIRLARI, SIRALAMA VE DIALOG MODELLERI
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Name,
    Size,
    CompSize,
    TypeOrMethod,
    Ratio,
    Modified,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowKind {
    ParentDir,
    FsDir,
    FsArchive,
    FsFile,
    ArcDir,
    ArcFile,
}

#[derive(Clone)]
struct DisplayRow {
    kind: RowKind,
    name: String,
    full_id: String, // Dosya sisteminde tam yol, arsivde ic yol
    size: u64,
    comp_size: Option<u64>,
    type_label: String,
    modified: String,
    encrypted: bool,
}

impl DisplayRow {
    fn ratio_percent(&self) -> Option<f64> {
        let comp = self.comp_size?;
        if self.size == 0 || matches!(self.kind, RowKind::ArcDir | RowKind::ParentDir) {
            return None;
        }
        Some((comp as f64 / self.size as f64) * 100.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusTone {
    Normal,
    Success,
    Error,
}

enum WorkerOutcome {
    Listed {
        archive_path: PathBuf,
        meta: ArchiveMeta,
        entries: Vec<UnifiedEntry>,
        password: Option<String>,
    },
    Created {
        out_path: PathBuf,
        message: String,
        open_folder: bool,
    },
    Extracted {
        dest_dir: PathBuf,
        message: String,
        open_folder: bool,
    },
    Verified {
        message: String,
    },
    PreviewOpened {
        message: String,
    },
    NeedPassword {
        archive_path: PathBuf,
        action: PasswordAction,
        error_hint: String,
    },
    Error(String),
}

#[derive(Clone)]
enum PasswordAction {
    OpenArchive,
    Extract {
        dest_dir: PathBuf,
        selected: Option<Vec<String>>,
        open_folder: bool,
        auto_close: bool,
    },
    Verify,
    PreviewEntry(String),
}

struct AddDialogState {
    inputs: Vec<PathBuf>,
    dest_path: String,
    format: CreateFormat,
    level: CompressionLevel,
    password: String,
    show_password: bool,
    open_after_done: bool,
}

struct ExtractDialogState {
    archive_path: PathBuf,
    dest_dir: String,
    to_subfolder: bool,
    only_selected: bool,
    selected_entries: Vec<String>,
    password: String,
    show_password: bool,
    open_after_done: bool,
}

struct PasswordModalState {
    archive_path: PathBuf,
    action: PasswordAction,
    password: String,
    show_password: bool,
    hint: String,
}

struct QuickBatch {
    inputs: Vec<PathBuf>,
    format: CreateFormat,
    level: CompressionLevel,
    last_added: Instant,
}

// ============================================================================
// 4. WINRAR TARZI ANA UYGULAMA DURUMU
// ============================================================================

struct WinRarApp {
    _running_guard: RunningGuard,
    settings: UserSettings,
    shell_integrated: bool,
    theme_applied: Option<bool>,

    // Gezinme durumu
    current_dir: PathBuf,
    address_text: String,
    history: Vec<PathBuf>,
    search_filter: String,

    // Arsiv gorunumu durumu (Some => Arsiv Modu, None => Dosya Sistemi Modu)
    open_archive: Option<PathBuf>,
    archive_meta: Option<ArchiveMeta>,
    archive_entries: Vec<UnifiedEntry>,
    archive_subpath: String,
    archive_password: Option<String>,

    // Tablo satirlari ve secim
    fs_rows: Vec<DisplayRow>,
    visible_rows: Vec<DisplayRow>,
    selected_ids: HashSet<String>,
    last_clicked_idx: Option<usize>,
    sort_col: SortCol,
    sort_asc: bool,

    // Sol klasor agaci
    expanded_tree_dirs: BTreeSet<PathBuf>,

    // Arka plan gorevi ve ilerleme
    busy: bool,
    progress_shared: Arc<Mutex<Option<ArchiveProgress>>>,
    progress_last: Option<ArchiveProgress>,
    cancel_flag: Option<Arc<AtomicBool>>,
    worker_result: Arc<Mutex<Option<WorkerOutcome>>>,

    // Modallar
    add_dialog: Option<AddDialogState>,
    extract_dialog: Option<ExtractDialogState>,
    password_modal: Option<PasswordModalState>,
    show_info_modal: bool,
    show_help_modal: bool,
    overwrite_confirm: Option<(AddDialogState, PathBuf)>,

    // Sag-tik hizli paketleme & otomatik kapanis
    quick_batch: Option<QuickBatch>,
    auto_close_on_success: bool,
    auto_close_at: Option<Instant>,
    last_ipc_poll: Instant,

    // Alt durum cubugu
    status_text: String,
    status_tone: StatusTone,
}

impl WinRarApp {
    fn new(cc: &eframe::CreationContext<'_>, mode: LaunchMode, guard: RunningGuard) -> Self {
        setup_turkish_fonts(&cc.egui_ctx);

        let settings = shell::load_settings();
        let start_dir = settings
            .last_dir
            .clone()
            .filter(|d| d.is_dir())
            .unwrap_or_else(default_start_dir);

        let mut app = Self {
            _running_guard: guard,
            shell_integrated: shell::is_shell_integrated(),
            theme_applied: None,
            current_dir: start_dir.clone(),
            address_text: start_dir.to_string_lossy().into_owned(),
            history: Vec::new(),
            search_filter: String::new(),
            open_archive: None,
            archive_meta: None,
            archive_entries: Vec::new(),
            archive_subpath: String::new(),
            archive_password: None,
            fs_rows: Vec::new(),
            visible_rows: Vec::new(),
            selected_ids: HashSet::new(),
            last_clicked_idx: None,
            sort_col: SortCol::Name,
            sort_asc: true,
            expanded_tree_dirs: BTreeSet::new(),
            busy: false,
            progress_shared: Arc::new(Mutex::new(None)),
            progress_last: None,
            cancel_flag: None,
            worker_result: Arc::new(Mutex::new(None)),
            add_dialog: None,
            extract_dialog: None,
            password_modal: None,
            show_info_modal: false,
            show_help_modal: false,
            overwrite_confirm: None,
            quick_batch: None,
            auto_close_on_success: false,
            auto_close_at: None,
            last_ipc_poll: Instant::now(),
            status_text:
                "Hazır. Klasör gez, arşive çift tıkla veya sürükle-bırak yap.".to_string(),
            status_tone: StatusTone::Normal,
            settings,
        };

        app.reload_fs_rows();
        app.apply_launch_mode(&cc.egui_ctx, mode);
        app
    }

    fn apply_theme_if_needed(&mut self, ctx: &egui::Context) {
        if self.theme_applied == Some(self.settings.dark_mode) {
            return;
        }
        self.theme_applied = Some(self.settings.dark_mode);
        let mut visuals = if self.settings.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.selection.bg_fill = if self.settings.dark_mode {
            Color32::from_rgb(52, 98, 198)
        } else {
            Color32::from_rgb(47, 102, 245)
        };
        visuals.window_corner_radius = CornerRadius::same(8);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(5);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(5);
        visuals.widgets.active.corner_radius = CornerRadius::same(5);
        ctx.set_visuals(visuals);
    }

    fn persist_settings(&self) {
        shell::save_settings(&self.settings);
    }

    fn reload_fs_rows(&mut self) {
        let mut rows = Vec::new();
        if let Some(parent) = self.current_dir.parent() {
            rows.push(DisplayRow {
                kind: RowKind::ParentDir,
                name: "..".to_string(),
                full_id: parent.to_string_lossy().into_owned(),
                size: 0,
                comp_size: None,
                type_label: "Üst Klasör".to_string(),
                modified: String::new(),
                encrypted: false,
            });
        }

        if let Ok(rd) = fs::read_dir(&self.current_dir) {
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            for entry in rd.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let meta = entry.metadata().ok();
                let modified = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .map(format_sys_time)
                    .unwrap_or_default();

                if p.is_dir() {
                    dirs.push(DisplayRow {
                        kind: RowKind::FsDir,
                        name,
                        full_id: p.to_string_lossy().into_owned(),
                        size: 0,
                        comp_size: None,
                        type_label: "Dosya Klasörü".to_string(),
                        modified,
                        encrypted: false,
                    });
                } else {
                    let sz = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    let is_arc = formats::is_supported_archive(&p);
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_uppercase())
                        .unwrap_or_default();
                    let type_label = if is_arc {
                        format!("{} Arşivi", if ext.is_empty() { "ARS" } else { &ext })
                    } else if ext.is_empty() {
                        "Dosya".to_string()
                    } else {
                        format!("{} Dosyası", ext)
                    };
                    files.push(DisplayRow {
                        kind: if is_arc {
                            RowKind::FsArchive
                        } else {
                            RowKind::FsFile
                        },
                        name,
                        full_id: p.to_string_lossy().into_owned(),
                        size: sz,
                        comp_size: None,
                        type_label,
                        modified,
                        encrypted: false,
                    });
                }
            }
            rows.extend(dirs);
            rows.extend(files);
        }

        self.fs_rows = rows;
        self.rebuild_visible_rows();
    }

    fn rebuild_visible_rows(&mut self) {
        let needle = self.search_filter.trim().to_lowercase();

        let mut rows = if self.open_archive.is_some() {
            let mut out = Vec::new();
            out.push(DisplayRow {
                kind: RowKind::ParentDir,
                name: "..".to_string(),
                full_id: "__PARENT__".to_string(),
                size: 0,
                comp_size: None,
                type_label: if self.archive_subpath.is_empty() {
                    "Klasöre Dön".to_string()
                } else {
                    "Üst Klasör".to_string()
                },
                modified: String::new(),
                encrypted: false,
            });

            let prefix = if self.archive_subpath.is_empty() {
                String::new()
            } else {
                format!("{}/", self.archive_subpath)
            };

            let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
            let mut dir_sizes: std::collections::HashMap<String, (u64, u64)> =
                std::collections::HashMap::new();
            let mut files = Vec::new();

            for e in &self.archive_entries {
                let Some(rest) = e.path.strip_prefix(&prefix) else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                if let Some((dir_name, _)) = rest.split_once('/') {
                    seen_dirs.insert(dir_name.to_string());
                    let full_dir = if prefix.is_empty() {
                        dir_name.to_string()
                    } else {
                        format!("{}{}", prefix, dir_name)
                    };
                    let entry = dir_sizes.entry(full_dir).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(e.orig_size);
                    entry.1 = entry.1.saturating_add(e.comp_size);
                } else if e.is_dir {
                    seen_dirs.insert(rest.to_string());
                } else {
                    files.push(DisplayRow {
                        kind: RowKind::ArcFile,
                        name: rest.to_string(),
                        full_id: e.path.clone(),
                        size: e.orig_size,
                        comp_size: Some(e.comp_size),
                        type_label: e.method.clone(),
                        modified: e.modified.clone(),
                        encrypted: e.encrypted,
                    });
                }
            }

            for d in seen_dirs {
                let full_dir = if prefix.is_empty() {
                    d.clone()
                } else {
                    format!("{}{}", prefix, d)
                };
                let (orig_sum, comp_sum) = dir_sizes.get(&full_dir).copied().unwrap_or((0, 0));
                out.push(DisplayRow {
                    kind: RowKind::ArcDir,
                    name: d,
                    full_id: full_dir,
                    size: orig_sum,
                    comp_size: if comp_sum > 0 { Some(comp_sum) } else { None },
                    type_label: "Klasör".to_string(),
                    modified: String::new(),
                    encrypted: false,
                });
            }
            out.extend(files);
            out
        } else {
            self.fs_rows.clone()
        };

        // Filtrele (.. satiri her zaman kalsin)
        if !needle.is_empty() {
            rows.retain(|r| {
                r.kind == RowKind::ParentDir || r.name.to_lowercase().contains(&needle)
            });
        }

        // Sirala: .. en ustte, sonra klasorler, sonra dosyalar
        let col = self.sort_col;
        let asc = self.sort_asc;
        rows.sort_by(|a, b| {
            let rank = |k: RowKind| match k {
                RowKind::ParentDir => 0,
                RowKind::FsDir | RowKind::ArcDir => 1,
                RowKind::FsArchive | RowKind::FsFile | RowKind::ArcFile => 2,
            };
            let ra = rank(a.kind);
            let rb = rank(b.kind);
            if ra != rb {
                return ra.cmp(&rb);
            }
            if ra == 0 {
                return std::cmp::Ordering::Equal;
            }
            let ord = match col {
                SortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortCol::Size => a.size.cmp(&b.size),
                SortCol::CompSize => a.comp_size.unwrap_or(0).cmp(&b.comp_size.unwrap_or(0)),
                SortCol::TypeOrMethod => a
                    .type_label
                    .to_lowercase()
                    .cmp(&b.type_label.to_lowercase()),
                SortCol::Ratio => {
                    let pa = a.ratio_percent().unwrap_or(101.0);
                    let pb = b.ratio_percent().unwrap_or(101.0);
                    pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
                }
                SortCol::Modified => a.modified.cmp(&b.modified),
            };
            if asc { ord } else { ord.reverse() }
        });

        self.visible_rows = rows;
    }

    fn navigate_to_dir(&mut self, new_dir: PathBuf) {
        if !new_dir.is_dir() {
            return;
        }
        if self.open_archive.is_none() && self.current_dir != new_dir {
            self.history.push(self.current_dir.clone());
        }
        self.open_archive = None;
        self.archive_meta = None;
        self.archive_entries.clear();
        self.archive_subpath.clear();
        self.archive_password = None;
        self.current_dir = new_dir.clone();
        self.address_text = new_dir.to_string_lossy().into_owned();
        self.selected_ids.clear();
        self.last_clicked_idx = None;
        self.settings.last_dir = Some(new_dir);
        self.persist_settings();
        self.reload_fs_rows();
    }

    fn go_up(&mut self) {
        if self.open_archive.is_some() {
            if self.archive_subpath.is_empty() {
                let cur = self.current_dir.clone();
                self.navigate_to_dir(cur);
            } else {
                if let Some((parent, _)) = self.archive_subpath.rsplit_once('/') {
                    self.archive_subpath = parent.to_string();
                } else {
                    self.archive_subpath.clear();
                }
                self.selected_ids.clear();
                self.last_clicked_idx = None;
                self.rebuild_visible_rows();
            }
        } else if let Some(parent) = self.current_dir.parent().map(Path::to_path_buf) {
            self.navigate_to_dir(parent);
        }
    }

    fn go_back(&mut self) {
        if self.open_archive.is_some() {
            self.go_up();
        } else if let Some(prev) = self.history.pop() {
            if prev.is_dir() {
                self.current_dir = prev.clone();
                self.address_text = prev.to_string_lossy().into_owned();
                self.selected_ids.clear();
                self.reload_fs_rows();
            }
        }
    }

    fn start_open_archive(&mut self, ctx: &egui::Context, path: PathBuf, password: Option<String>) {
        if self.busy {
            return;
        }
        if let Some(par) = path.parent().filter(|p| p.is_dir()) {
            self.current_dir = par.to_path_buf();
            self.settings.last_dir = Some(par.to_path_buf());
            self.persist_settings();
        }
        self.busy = true;
        self.progress_last = Some(ArchiveProgress {
            stage: ProgressStage::Scanning,
            percent: 30.0,
            processed_bytes: 0,
            total_bytes: 0,
            current_item: path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        });
        self.status_text = format!("Arşiv okunuyor: {}...", path.display());
        self.status_tone = StatusTone::Normal;

        let res_slot = self.worker_result.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let outcome = match formats::list_any(&path, password.as_deref()) {
                Ok((meta, entries)) => WorkerOutcome::Listed {
                    archive_path: path,
                    meta,
                    entries,
                    password,
                },
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    WorkerOutcome::NeedPassword {
                        archive_path: path,
                        action: PasswordAction::OpenArchive,
                        error_hint: e.to_string(),
                    }
                }
                Err(e) => WorkerOutcome::Error(format!("Arşiv açılamadı: {}", e)),
            };
            if let Ok(mut g) = res_slot.lock() {
                *g = Some(outcome);
            }
            ctx_clone.request_repaint();
        });
    }

    fn open_add_dialog(&mut self, inputs: Vec<PathBuf>) {
        if inputs.is_empty() {
            self.status_text = "Paketlemek için önce dosya veya klasör seç.".to_string();
            self.status_tone = StatusTone::Error;
            return;
        }
        let format = CreateFormat::Ugr;
        let dest = compute_smart_archive_dest(&inputs, format);
        self.add_dialog = Some(AddDialogState {
            inputs,
            dest_path: dest.to_string_lossy().into_owned(),
            format,
            level: self.settings.level,
            password: String::new(),
            show_password: false,
            open_after_done: self.settings.open_after_done,
        });
    }

    fn open_extract_dialog(&mut self, archive_path: PathBuf) {
        let selected_entries: Vec<String> = if self.open_archive.as_ref() == Some(&archive_path) {
            self.selected_ids
                .iter()
                .filter(|id| *id != "__PARENT__")
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let parent = archive_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.current_dir.clone());
        let stem = formats::archive_stem(&archive_path);
        let to_subfolder = self.settings.extract_to_subfolder;
        let dest = if to_subfolder {
            parent.join(&stem)
        } else {
            parent
        };
        self.extract_dialog = Some(ExtractDialogState {
            archive_path,
            dest_dir: dest.to_string_lossy().into_owned(),
            to_subfolder,
            only_selected: !selected_entries.is_empty(),
            selected_entries,
            password: self.archive_password.clone().unwrap_or_default(),
            show_password: false,
            open_after_done: self.settings.open_after_done,
        });
    }

    fn start_create_job(
        &mut self,
        ctx: &egui::Context,
        out_path: PathBuf,
        format: CreateFormat,
        inputs: Vec<PathBuf>,
        password: Option<String>,
        level: CompressionLevel,
        open_folder: bool,
    ) {
        if self.busy {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.busy = true;
        self.cancel_flag = Some(cancel.clone());
        self.progress_last = None;
        self.status_text = format!("Arşiv oluşturuluyor: {}...", out_path.display());
        self.status_tone = StatusTone::Normal;

        let prog_slot = self.progress_shared.clone();
        let res_slot = self.worker_result.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let cancel_c = cancel.clone();
            let res = formats::create_any(&out_path, format, &inputs, password.as_deref(), level, |p| {
                if let Ok(mut g) = prog_slot.lock() {
                    *g = Some(p);
                }
                ctx_clone.request_repaint();
                !cancel_c.load(Ordering::Relaxed)
            });

            let outcome = match res {
                Ok(st) => {
                    let ratio = if st.original_bytes > 0 {
                        let saved =
                            100.0 * (1.0 - (st.archive_bytes as f64 / st.original_bytes as f64));
                        if saved >= 0.0 {
                            format!(" (%{:.1} tasarruf)", saved)
                        } else {
                            String::new()
                        }
                    } else {
                        String::new()
                    };
                    WorkerOutcome::Created {
                        out_path,
                        message: format!(
                            "Tamamlandı: {} dosya • {} -> {}{}",
                            st.file_count,
                            format_size(st.original_bytes),
                            format_size(st.archive_bytes),
                            ratio
                        ),
                        open_folder,
                    }
                }
                Err(e) => WorkerOutcome::Error(format!("Paketleme hatası: {}", e)),
            };
            if let Ok(mut g) = res_slot.lock() {
                *g = Some(outcome);
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_extract_job(
        &mut self,
        ctx: &egui::Context,
        archive_path: PathBuf,
        dest_dir: PathBuf,
        password: Option<String>,
        selected: Option<Vec<String>>,
        open_folder: bool,
        auto_close: bool,
    ) {
        if self.busy {
            return;
        }
        self.auto_close_on_success = auto_close;
        let cancel = Arc::new(AtomicBool::new(false));
        self.busy = true;
        self.cancel_flag = Some(cancel.clone());
        self.progress_last = None;
        self.status_text = format!("Arşiv çıkarılıyor: {}...", archive_path.display());
        self.status_tone = StatusTone::Normal;

        let prog_slot = self.progress_shared.clone();
        let res_slot = self.worker_result.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let cancel_c = cancel.clone();
            let res = formats::extract_any(
                &archive_path,
                &dest_dir,
                password.as_deref(),
                selected.as_deref(),
                |p| {
                    if let Ok(mut g) = prog_slot.lock() {
                        *g = Some(p);
                    }
                    ctx_clone.request_repaint();
                    !cancel_c.load(Ordering::Relaxed)
                },
            );

            let outcome = match res {
                Ok(st) => WorkerOutcome::Extracted {
                    dest_dir,
                    message: format!(
                        "Çıkarıldı: {} dosya ({}) doğrulandı ve açıldı.",
                        st.file_count,
                        format_size(st.extracted_bytes)
                    ),
                    open_folder,
                },
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    WorkerOutcome::NeedPassword {
                        archive_path,
                        action: PasswordAction::Extract {
                            dest_dir,
                            selected,
                            open_folder,
                            auto_close,
                        },
                        error_hint: e.to_string(),
                    }
                }
                Err(e) => WorkerOutcome::Error(format!("Çıkarma hatası: {}", e)),
            };
            if let Ok(mut g) = res_slot.lock() {
                *g = Some(outcome);
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_verify_job(
        &mut self,
        ctx: &egui::Context,
        archive_path: PathBuf,
        password: Option<String>,
    ) {
        if self.busy {
            return;
        }
        self.auto_close_on_success = false;
        let cancel = Arc::new(AtomicBool::new(false));
        self.busy = true;
        self.cancel_flag = Some(cancel.clone());
        self.progress_last = None;
        self.status_text = format!("Bütünlük sınanıyor: {}...", archive_path.display());
        self.status_tone = StatusTone::Normal;

        let prog_slot = self.progress_shared.clone();
        let res_slot = self.worker_result.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let cancel_c = cancel.clone();
            let res = formats::verify_any(&archive_path, password.as_deref(), |p| {
                if let Ok(mut g) = prog_slot.lock() {
                    *g = Some(p);
                }
                ctx_clone.request_repaint();
                !cancel_c.load(Ordering::Relaxed)
            });
            let outcome = match res {
                Ok(st) => WorkerOutcome::Verified {
                    message: format!(
                        "Sağlam: {} dosya ({}) • {}",
                        st.file_count,
                        format_size(st.verified_bytes),
                        st.detail
                    ),
                },
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    WorkerOutcome::NeedPassword {
                        archive_path,
                        action: PasswordAction::Verify,
                        error_hint: e.to_string(),
                    }
                }
                Err(e) => WorkerOutcome::Error(format!("Doğrulama hatası: {}", e)),
            };
            if let Ok(mut g) = res_slot.lock() {
                *g = Some(outcome);
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_preview_entry(
        &mut self,
        ctx: &egui::Context,
        archive_path: PathBuf,
        entry_path: String,
        password: Option<String>,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress_last = Some(ArchiveProgress {
            stage: ProgressStage::Unpacking,
            percent: 45.0,
            processed_bytes: 0,
            total_bytes: 0,
            current_item: entry_path.clone(),
        });
        self.status_text = format!("Önizleme için açılıyor: {}...", entry_path);
        self.status_tone = StatusTone::Normal;

        let res_slot = self.worker_result.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let outcome =
                match formats::extract_single_to_temp(&archive_path, &entry_path, password.as_deref())
                {
                    Ok(tmp_file) => {
                        dialogs::open_with_default_app(&tmp_file);
                        WorkerOutcome::PreviewOpened {
                            message: format!("Açıldı: {}", entry_path),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        WorkerOutcome::NeedPassword {
                            archive_path,
                            action: PasswordAction::PreviewEntry(entry_path),
                            error_hint: e.to_string(),
                        }
                    }
                    Err(e) => WorkerOutcome::Error(format!("Dosya açılamadı: {}", e)),
                };
            if let Ok(mut g) = res_slot.lock() {
                *g = Some(outcome);
            }
            ctx_clone.request_repaint();
        });
    }

    fn apply_launch_mode(&mut self, ctx: &egui::Context, mode: LaunchMode) {
        match mode {
            LaunchMode::Normal => {}
            LaunchMode::OpenArchive(p) => {
                self.auto_close_on_success = false;
                self.start_open_archive(ctx, p, None);
            }
            LaunchMode::PackUi(paths) => {
                self.auto_close_on_success = false;
                if let Some(par) = paths.first().and_then(|p| p.parent()).filter(|d| d.is_dir()) {
                    self.navigate_to_dir(par.to_path_buf());
                }
                self.open_add_dialog(paths);
            }
            LaunchMode::QuickPack {
                inputs,
                format,
                level,
            } => {
                let batch = self.quick_batch.get_or_insert(QuickBatch {
                    inputs: Vec::new(),
                    format,
                    level,
                    last_added: Instant::now(),
                });
                if format == CreateFormat::Zip {
                    batch.format = CreateFormat::Zip;
                }
                if level == CompressionLevel::Max {
                    batch.level = CompressionLevel::Max;
                }
                for p in inputs {
                    if !batch.inputs.contains(&p) {
                        batch.inputs.push(p);
                    }
                }
                batch.last_added = Instant::now();
                self.status_text = format!(
                    "{} öğe hızlı paketleme için toplanıyor...",
                    batch.inputs.len()
                );
                self.status_tone = StatusTone::Normal;
            }
            LaunchMode::ExtractHere(p) => {
                let dest = p
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(default_start_dir);
                self.start_extract_job(
                    ctx,
                    p,
                    dest,
                    None,
                    None,
                    self.settings.open_after_done,
                    true,
                );
            }
            LaunchMode::ExtractFolder(p) => {
                let par = p
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(default_start_dir);
                let dest = par.join(formats::archive_stem(&p));
                self.start_extract_job(
                    ctx,
                    p,
                    dest,
                    None,
                    None,
                    self.settings.open_after_done,
                    true,
                );
            }
            LaunchMode::VerifyArchive(p) => {
                self.start_verify_job(ctx, p, None);
            }
        }
    }

    fn selected_fs_paths(&self) -> Vec<PathBuf> {
        if self.open_archive.is_some() {
            return Vec::new();
        }
        self.visible_rows
            .iter()
            .filter(|r| r.kind != RowKind::ParentDir && self.selected_ids.contains(&r.full_id))
            .map(|r| PathBuf::from(&r.full_id))
            .collect()
    }

    fn active_archive_target(&self) -> Option<PathBuf> {
        if let Some(arc) = &self.open_archive {
            return Some(arc.clone());
        }
        for r in &self.visible_rows {
            if r.kind == RowKind::FsArchive && self.selected_ids.contains(&r.full_id) {
                return Some(PathBuf::from(&r.full_id));
            }
        }
        None
    }

    fn trigger_add_action(&mut self) {
        if self.busy {
            return;
        }
        let sel = self.selected_fs_paths();
        if !sel.is_empty() {
            self.open_add_dialog(sel);
        } else {
            let picked = unsafe {
                dialogs::pick_multiple_files(ptr::null_mut(), Some(&self.current_dir))
            };
            if !picked.is_empty() {
                self.open_add_dialog(picked);
            }
        }
    }

    fn trigger_extract_action(&mut self) {
        if self.busy {
            return;
        }
        if let Some(arc) = self.active_archive_target() {
            self.open_extract_dialog(arc);
        } else if let Some(picked) =
            unsafe { dialogs::pick_archive_file(ptr::null_mut(), Some(&self.current_dir)) }
        {
            self.open_extract_dialog(picked);
        }
    }

    fn trigger_extract_here_action(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let Some(arc) = self.active_archive_target() else {
            self.status_text = "Çıkarılacak bir arşiv seçili değil.".to_string();
            self.status_tone = StatusTone::Error;
            return;
        };
        let selected: Option<Vec<String>> = if self.open_archive.as_ref() == Some(&arc) {
            let list: Vec<String> = self
                .selected_ids
                .iter()
                .filter(|id| *id != "__PARENT__")
                .cloned()
                .collect();
            if list.is_empty() {
                None
            } else {
                Some(list)
            }
        } else {
            None
        };
        let dest = arc
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.current_dir.clone());
        let pw = self.archive_password.clone();
        let open_dir = self.settings.open_after_done;
        self.start_extract_job(ctx, arc, dest, pw, selected, open_dir, false);
    }

    fn trigger_verify_action(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if let Some(arc) = self.active_archive_target() {
            let pw = self.archive_password.clone();
            self.start_verify_job(ctx, arc, pw);
        } else {
            self.status_text = "Sınamak için bir arşiv seç veya aç.".to_string();
            self.status_tone = StatusTone::Error;
        }
    }

    fn trigger_view_action(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if let Some(arc) = self.open_archive.clone() {
            if let Some(row) = self
                .visible_rows
                .iter()
                .find(|r| self.selected_ids.contains(&r.full_id))
                .cloned()
            {
                self.activate_row(ctx, &row);
            } else {
                self.start_open_archive(ctx, arc, self.archive_password.clone());
            }
            return;
        }
        if let Some(row) = self
            .visible_rows
            .iter()
            .find(|r| self.selected_ids.contains(&r.full_id))
            .cloned()
        {
            self.activate_row(ctx, &row);
        }
    }

    fn activate_row(&mut self, ctx: &egui::Context, row: &DisplayRow) {
        match row.kind {
            RowKind::ParentDir => self.go_up(),
            RowKind::FsDir => self.navigate_to_dir(PathBuf::from(&row.full_id)),
            RowKind::FsArchive => {
                self.start_open_archive(ctx, PathBuf::from(&row.full_id), None);
            }
            RowKind::FsFile => {
                dialogs::open_with_default_app(Path::new(&row.full_id));
            }
            RowKind::ArcDir => {
                self.archive_subpath = row.full_id.clone();
                self.selected_ids.clear();
                self.last_clicked_idx = None;
                self.rebuild_visible_rows();
            }
            RowKind::ArcFile => {
                if let Some(arc) = self.open_archive.clone() {
                    let pw = self.archive_password.clone();
                    self.start_preview_entry(ctx, arc, row.full_id.clone(), pw);
                }
            }
        }
    }

    fn poll_background_events(&mut self, ctx: &egui::Context) {
        // 1. Worker ilerlemesini cek
        if let Ok(mut g) = self.progress_shared.lock() {
            if let Some(p) = g.take() {
                self.progress_last = Some(p);
            }
        }

        // 2. Worker sonucunu isle
        let outcome = self.worker_result.lock().ok().and_then(|mut g| g.take());
        if let Some(res) = outcome {
            self.busy = false;
            self.cancel_flag = None;
            match res {
                WorkerOutcome::Listed {
                    archive_path,
                    meta,
                    entries,
                    password,
                } => {
                    let count = entries.len();
                    self.open_archive = Some(archive_path.clone());
                    self.address_text = archive_path.to_string_lossy().into_owned();
                    self.archive_meta = Some(meta);
                    self.archive_entries = entries;
                    self.archive_subpath.clear();
                    self.archive_password = password;
                    self.selected_ids.clear();
                    self.last_clicked_idx = None;
                    self.progress_last = None;
                    self.status_text = format!("Arşiv açıldı: {} öğe listelendi.", count);
                    self.status_tone = StatusTone::Success;
                    self.rebuild_visible_rows();
                }
                WorkerOutcome::Created {
                    out_path,
                    message,
                    open_folder,
                } => {
                    self.progress_last = Some(ArchiveProgress {
                        stage: ProgressStage::Packing,
                        percent: 100.0,
                        processed_bytes: 1,
                        total_bytes: 1,
                        current_item: "Tamamlandı".to_string(),
                    });
                    self.status_text = message;
                    self.status_tone = StatusTone::Success;
                    if self.open_archive.is_none() {
                        self.reload_fs_rows();
                    }
                    if open_folder && !self.auto_close_on_success {
                        dialogs::reveal_in_explorer(&out_path);
                    }
                    if self.auto_close_on_success {
                        self.auto_close_at = Some(Instant::now() + Duration::from_millis(900));
                    }
                }
                WorkerOutcome::Extracted {
                    dest_dir,
                    message,
                    open_folder,
                } => {
                    self.progress_last = Some(ArchiveProgress {
                        stage: ProgressStage::Unpacking,
                        percent: 100.0,
                        processed_bytes: 1,
                        total_bytes: 1,
                        current_item: "Tamamlandı".to_string(),
                    });
                    self.status_text = message;
                    self.status_tone = StatusTone::Success;
                    if self.open_archive.is_none() {
                        self.reload_fs_rows();
                    }
                    if open_folder {
                        dialogs::reveal_in_explorer(&dest_dir);
                    }
                    if self.auto_close_on_success {
                        self.auto_close_at = Some(Instant::now() + Duration::from_millis(900));
                    }
                }
                WorkerOutcome::Verified { message } => {
                    self.progress_last = Some(ArchiveProgress {
                        stage: ProgressStage::Verifying,
                        percent: 100.0,
                        processed_bytes: 1,
                        total_bytes: 1,
                        current_item: "Sağlam".to_string(),
                    });
                    self.status_text = message;
                    self.status_tone = StatusTone::Success;
                }
                WorkerOutcome::PreviewOpened { message } => {
                    self.progress_last = None;
                    self.status_text = message;
                    self.status_tone = StatusTone::Success;
                }
                WorkerOutcome::NeedPassword {
                    archive_path,
                    action,
                    error_hint,
                } => {
                    self.progress_last = None;
                    self.status_text = error_hint.clone();
                    self.status_tone = StatusTone::Error;
                    self.password_modal = Some(PasswordModalState {
                        archive_path,
                        action,
                        password: String::new(),
                        show_password: false,
                        hint: error_hint,
                    });
                }
                WorkerOutcome::Error(err) => {
                    self.progress_last = None;
                    self.status_text = err;
                    self.status_tone = StatusTone::Error;
                    self.auto_close_on_success = false;
                }
            }
        }

        // 3. IPC kutusunu periyodik tara
        if self.last_ipc_poll.elapsed() >= Duration::from_millis(150) {
            self.last_ipc_poll = Instant::now();
            let incoming = drain_ipc_inbox();
            if !incoming.is_empty() {
                let focus_needed = incoming
                    .iter()
                    .any(|m| !matches!(m, LaunchMode::QuickPack { .. }));
                for m in incoming {
                    self.apply_launch_mode(ctx, m);
                }
                if focus_needed {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
            }
        }

        // 4. Hizli sag-tik toplama zamani dolduysa isi baslat
        if !self.busy {
            let ready = self
                .quick_batch
                .as_ref()
                .map(|b| b.last_added.elapsed() >= Duration::from_millis(260))
                .unwrap_or(false);
            if ready {
                if let Some(batch) = self.quick_batch.take() {
                    let out = make_unique_path(compute_smart_archive_dest(&batch.inputs, batch.format));
                    self.auto_close_on_success = true;
                    self.start_create_job(
                        ctx,
                        out,
                        batch.format,
                        batch.inputs,
                        None,
                        batch.level,
                        false,
                    );
                }
            }
        }

        // 5. Otomatik kapanis zamanlayicisi
        if let Some(close_at) = self.auto_close_at {
            if Instant::now() >= close_at {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        } else if self.quick_batch.is_some() || self.busy {
            ctx.request_repaint_after(Duration::from_millis(60));
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| p.exists())
                .collect()
        });
        if dropped.is_empty() || self.busy {
            return;
        }
        if dropped.len() == 1 && formats::is_supported_archive(&dropped[0]) {
            self.start_open_archive(ctx, dropped[0].clone(), None);
        } else {
            self.open_add_dialog(dropped);
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let wants_kb = ctx.egui_wants_keyboard_input();

        ctx.input(|i| {
            if i.key_pressed(egui::Key::Escape) {
                if self.busy {
                    if let Some(flag) = &self.cancel_flag {
                        flag.store(true, Ordering::Relaxed);
                    }
                    self.auto_close_on_success = false;
                    self.status_text = "İptal ediliyor...".to_string();
                    self.status_tone = StatusTone::Error;
                } else if self.overwrite_confirm.is_some() {
                    self.overwrite_confirm = None;
                } else if self.password_modal.is_some() {
                    self.password_modal = None;
                } else if self.add_dialog.is_some() {
                    self.add_dialog = None;
                } else if self.extract_dialog.is_some() {
                    self.extract_dialog = None;
                } else if self.show_info_modal {
                    self.show_info_modal = false;
                } else if self.show_help_modal {
                    self.show_help_modal = false;
                }
            }
        });

        let has_modal = self.add_dialog.is_some()
            || self.extract_dialog.is_some()
            || self.password_modal.is_some()
            || self.overwrite_confirm.is_some()
            || self.show_info_modal
            || self.show_help_modal;

        if wants_kb || has_modal {
            return;
        }

        let (alt_a, alt_e, alt_t, alt_i, ctrl_o, ctrl_t, ctrl_a, ctrl_v, back, f5, enter) =
            ctx.input(|i| {
                (
                    i.modifiers.alt && i.key_pressed(egui::Key::A),
                    i.modifiers.alt && i.key_pressed(egui::Key::E),
                    i.modifiers.alt && i.key_pressed(egui::Key::T),
                    i.modifiers.alt && i.key_pressed(egui::Key::I),
                    i.modifiers.ctrl && i.key_pressed(egui::Key::O),
                    i.modifiers.ctrl && i.key_pressed(egui::Key::T),
                    i.modifiers.ctrl && i.key_pressed(egui::Key::A),
                    i.modifiers.ctrl && i.key_pressed(egui::Key::V),
                    i.key_pressed(egui::Key::Backspace),
                    i.key_pressed(egui::Key::F5),
                    i.key_pressed(egui::Key::Enter),
                )
            });

        if alt_a {
            self.trigger_add_action();
        } else if alt_e {
            self.trigger_extract_action();
        } else if alt_t {
            self.trigger_verify_action(ctx);
        } else if alt_i {
            if self.open_archive.is_some() {
                self.show_info_modal = true;
            }
        } else if ctrl_o {
            if let Some(p) =
                unsafe { dialogs::pick_archive_file(ptr::null_mut(), Some(&self.current_dir)) }
            {
                self.start_open_archive(ctx, p, None);
            }
        } else if ctrl_t {
            self.settings.show_folder_tree = !self.settings.show_folder_tree;
            self.persist_settings();
        } else if ctrl_a {
            self.selected_ids.clear();
            for r in &self.visible_rows {
                if r.kind != RowKind::ParentDir {
                    self.selected_ids.insert(r.full_id.clone());
                }
            }
        } else if ctrl_v && !self.busy {
            let pasted = unsafe { dialogs::read_clipboard_files(ptr::null_mut()) };
            if !pasted.is_empty() {
                if pasted.len() == 1 && formats::is_supported_archive(&pasted[0]) {
                    self.start_open_archive(ctx, pasted[0].clone(), None);
                } else {
                    self.open_add_dialog(pasted);
                }
            }
        } else if back {
            self.go_up();
        } else if f5 {
            if let Some(arc) = self.open_archive.clone() {
                self.start_open_archive(ctx, arc, self.archive_password.clone());
            } else {
                self.reload_fs_rows();
            }
        } else if enter {
            if let Some(row) = self
                .visible_rows
                .iter()
                .find(|r| self.selected_ids.contains(&r.full_id))
                .cloned()
            {
                self.activate_row(ctx, &row);
            }
        }
    }

    fn toggle_shell_integration(&mut self) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        if self.shell_integrated {
            match shell::unregister_shell_integration() {
                Ok(()) => {
                    self.shell_integrated = false;
                    self.status_text = "Windows sağ tık menüsü kaldırıldı.".to_string();
                    self.status_tone = StatusTone::Normal;
                }
                Err(e) => {
                    self.status_text = e;
                    self.status_tone = StatusTone::Error;
                }
            }
        } else {
            match shell::register_shell_integration(&exe) {
                Ok(()) => {
                    self.shell_integrated = true;
                    self.status_text =
                        "Sağ tık menüsü kuruldu (.ugr, .zip, .rar, .7z ve tüm dosyalar).".to_string();
                    self.status_tone = StatusTone::Success;
                }
                Err(e) => {
                    self.status_text = e;
                    self.status_tone = StatusTone::Error;
                }
            }
        }
    }
}

// ============================================================================
// 5. EFRAME APP ARAYUZ CIZIMI (WINRAR DUZENI)
// ============================================================================

impl eframe::App for WinRarApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.apply_theme_if_needed(ctx);
        self.poll_background_events(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_theme_if_needed(&ctx);
        self.handle_dropped_files(&ctx);
        self.handle_shortcuts(&ctx);

        // 1. UST MENU, WINRAR ARAC CUBUGU VE ADRES CUBUGU
        egui::Panel::top("winrar_top_panel").show(ui, |ui| {
            self.draw_menu_bar(ui, &ctx);
            ui.separator();
            self.draw_toolbar(ui, &ctx);
            ui.separator();
            self.draw_address_bar(ui, &ctx);
        });

        // 2. ALT DURUM CUBUGU VE CANLI ILERLEME
        egui::Panel::bottom("winrar_bottom_panel").show(ui, |ui| {
            self.draw_status_bar(ui);
        });

        // 3. SOL KLASOR AGACI (WINRAR FOLDERS PANELI)
        if self.settings.show_folder_tree {
            egui::Panel::left("winrar_folder_tree")
                .resizable(true)
                .default_size(210.0)
                .min_size(150.0)
                .max_size(380.0)
                .show(ui, |ui| {
                    self.draw_folder_tree(ui);
                });
        }

        // 4. MERKEZ DOSYA / ARSIV TABLOSU
        egui::CentralPanel::default().show(ui, |ui| {
            self.draw_archive_banner(ui);
            self.draw_file_table(ui, &ctx);
        });

        // 5. WINRAR PENCERELERI (MODALLAR)
        self.draw_modals(&ctx);
    }
}

impl WinRarApp {
    fn draw_menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Dosya", |ui| {
                if ui.button("Arşiv Aç... (Ctrl+O)").clicked() {
                    ui.close();
                    if let Some(p) = unsafe {
                        dialogs::pick_archive_file(ptr::null_mut(), Some(&self.current_dir))
                    } {
                        self.start_open_archive(ctx, p, None);
                    }
                }
                if ui.button("Panodan Dosya/Arşiv Yapıştır (Ctrl+V)").clicked() {
                    ui.close();
                    let pasted = unsafe { dialogs::read_clipboard_files(ptr::null_mut()) };
                    if pasted.len() == 1 && formats::is_supported_archive(&pasted[0]) {
                        self.start_open_archive(ctx, pasted[0].clone(), None);
                    } else if !pasted.is_empty() {
                        self.open_add_dialog(pasted);
                    }
                }
                if self.open_archive.is_some() && ui.button("Klasör Görünümüne Dön").clicked() {
                    ui.close();
                    let cur = self.current_dir.clone();
                    self.navigate_to_dir(cur);
                }
                ui.separator();
                if ui.button("Çıkış").clicked() {
                    ui.close();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });

            ui.menu_button("Komutlar", |ui| {
                if ui.button("Arşive Ekle... (Alt+A)").clicked() {
                    ui.close();
                    self.trigger_add_action();
                }
                if ui.button("Belirtilen Klasöre Çıkart... (Alt+E)").clicked() {
                    ui.close();
                    self.trigger_extract_action();
                }
                if ui.button("Buraya Çıkar").clicked() {
                    ui.close();
                    self.trigger_extract_here_action(ctx);
                }
                if ui.button("Arşivi Sına / Doğrula (Alt+T)").clicked() {
                    ui.close();
                    self.trigger_verify_action(ctx);
                }
                if ui.button("Görüntüle / Aç (Enter)").clicked() {
                    ui.close();
                    self.trigger_view_action(ctx);
                }
            });

            ui.menu_button("Araçlar", |ui| {
                let lbl = if self.shell_integrated {
                    "Sağ Tık Menüsünü Kaldır"
                } else {
                    "Sağ Tık Menüsünü Kur (.ugr/.zip/.rar/.7z)"
                };
                if ui.button(lbl).clicked() {
                    ui.close();
                    self.toggle_shell_integration();
                }
                if self.open_archive.is_some() && ui.button("Arşiv Bilgisi (Alt+I)").clicked() {
                    ui.close();
                    self.show_info_modal = true;
                }
            });

            ui.menu_button("Seçenekler", |ui| {
                if ui
                    .checkbox(&mut self.settings.show_folder_tree, "Klasör Ağacını Göster (Ctrl+T)")
                    .changed()
                {
                    self.persist_settings();
                }
                if ui
                    .checkbox(&mut self.settings.extract_to_subfolder, "Varsayılan: Alt Klasöre Çıkar")
                    .changed()
                {
                    self.persist_settings();
                }
                if ui
                    .checkbox(&mut self.settings.open_after_done, "İşlem Bitince Klasörü Aç")
                    .changed()
                {
                    self.persist_settings();
                }
                if ui
                    .checkbox(&mut self.settings.dark_mode, "Koyu Tema")
                    .changed()
                {
                    self.theme_applied = None;
                    self.persist_settings();
                }
            });

            ui.menu_button("Yardım", |ui| {
                if ui.button("Desteklenen Formatlar & Kısayollar").clicked() {
                    ui.close();
                    self.show_help_modal = true;
                }
            });
        });
    }

    fn draw_toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let has_arc = self.active_archive_target().is_some();
        let has_sel = self
            .visible_rows
            .iter()
            .any(|r| r.kind != RowKind::ParentDir && self.selected_ids.contains(&r.full_id));

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;

            let tool_btn = |ui: &mut egui::Ui, icon: &str, text: &str, enabled: bool, tip: &str| -> bool {
                ui.add_enabled_ui(enabled, |ui| {
                    let btn = egui::Button::new(
                        RichText::new(format!("{}\n{}", icon, text)).size(12.5),
                    )
                    .min_size(Vec2::new(66.0, 44.0));
                    ui.add(btn).on_hover_text(tip).clicked()
                })
                .inner
            };

            if tool_btn(
                ui,
                "➕",
                "Ekle",
                !self.busy,
                "Seçili dosya/klasörlerden yeni arşiv oluştur (Alt+A)",
            ) {
                self.trigger_add_action();
            }
            if tool_btn(
                ui,
                "📤",
                "Çıkart",
                !self.busy && has_arc,
                "Arşivi hedef klasöre çıkart (Alt+E)",
            ) {
                self.trigger_extract_action();
            }
            if tool_btn(
                ui,
                "📥",
                "Buraya Çıkar",
                !self.busy && has_arc,
                "Arşivi doğrudan bulunduğu klasöre çıkart",
            ) {
                self.trigger_extract_here_action(ctx);
            }
            if tool_btn(
                ui,
                "🛡",
                "Sına",
                !self.busy && has_arc,
                "Arşiv bütünlüğünü doğrula (Alt+T)",
            ) {
                self.trigger_verify_action(ctx);
            }
            if tool_btn(
                ui,
                "👁",
                "Görüntüle",
                !self.busy && (has_sel || self.open_archive.is_some()),
                "Seçili öğeyi veya arşivi aç (Enter)",
            ) {
                self.trigger_view_action(ctx);
            }
            if tool_btn(
                ui,
                "ℹ",
                "Bilgi",
                self.open_archive.is_some(),
                "Açık arşiv hakkında ayrıntılı bilgi (Alt+I)",
            ) {
                self.show_info_modal = true;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let theme_lbl = if self.settings.dark_mode {
                    "☀ Açık"
                } else {
                    "🌙 Koyu"
                };
                if ui.button(theme_lbl).clicked() {
                    self.settings.dark_mode = !self.settings.dark_mode;
                    self.theme_applied = None;
                    self.persist_settings();
                }

                let shell_btn = if self.shell_integrated {
                    egui::Button::new(RichText::new("Sağ Tık ✓").color(Color32::from_rgb(72, 212, 134)))
                } else {
                    egui::Button::new("Sağ Tık Kur")
                };
                if ui
                    .add(shell_btn)
                    .on_hover_text("Windows sağ tık menüsü kur / kaldır")
                    .clicked()
                {
                    self.toggle_shell_integration();
                }

                if ui
                    .selectable_label(self.settings.show_folder_tree, "📁 Ağaç")
                    .on_hover_text("Klasör ağacını aç/kapat (Ctrl+T)")
                    .clicked()
                {
                    self.settings.show_folder_tree = !self.settings.show_folder_tree;
                    self.persist_settings();
                }
            });
        });
    }

    fn draw_address_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            if ui
                .button("⬆")
                .on_hover_text("Üst klasöre çık (Backspace)")
                .clicked()
            {
                self.go_up();
            }
            if ui
                .add_enabled(
                    !self.history.is_empty() || self.open_archive.is_some(),
                    egui::Button::new("◀"),
                )
                .on_hover_text("Geri")
                .clicked()
            {
                self.go_back();
            }
            if ui.button("🔄").on_hover_text("Yenile (F5)").clicked() {
                if let Some(arc) = self.open_archive.clone() {
                    self.start_open_archive(ctx, arc, self.archive_password.clone());
                } else {
                    self.reload_fs_rows();
                }
            }

            let cur_lbl = self
                .current_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.current_dir.to_string_lossy().into_owned());
            egui::ComboBox::from_id_salt("quick_drive_combo")
                .selected_text(format!("📂 {}", cur_lbl))
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (name, p) in quick_places() {
                        if ui.selectable_label(self.current_dir == p, name).clicked() {
                            self.navigate_to_dir(p);
                        }
                    }
                    ui.separator();
                    for drv in list_windows_drives() {
                        let lbl = drv.to_string_lossy().into_owned();
                        if ui.selectable_label(self.current_dir == drv, lbl).clicked() {
                            self.navigate_to_dir(drv);
                        }
                    }
                });

            let avail = (ui.available_width() - 185.0).max(160.0);
            let addr_resp = ui.add_sized(
                [avail, 22.0],
                egui::TextEdit::singleline(&mut self.address_text),
            );
            if addr_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let target = PathBuf::from(self.address_text.trim());
                if target.is_dir() {
                    self.navigate_to_dir(target);
                } else if formats::is_supported_archive(&target) {
                    self.start_open_archive(ctx, target, None);
                } else {
                    self.status_text = format!("Yol bulunamadı: {}", target.display());
                    self.status_tone = StatusTone::Error;
                }
            }

            let filter_resp = ui.add_sized(
                [ui.available_width().max(100.0), 22.0],
                egui::TextEdit::singleline(&mut self.search_filter).hint_text("🔍 Filtrele..."),
            );
            if filter_resp.changed() {
                self.rebuild_visible_rows();
            }
        });
    }

    fn draw_folder_tree(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Klasörler").size(13.5));
        ui.separator();

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (name, p) in quick_places() {
                let sel = self.open_archive.is_none() && self.current_dir == p;
                if ui.selectable_label(sel, format!("★ {}", name)).clicked() {
                    self.navigate_to_dir(p);
                }
            }
            ui.separator();

            for drv in list_windows_drives() {
                let label = format!("💾 {}", drv.to_string_lossy());
                let is_cur_drive = self.current_dir.starts_with(&drv);
                let is_open = self.expanded_tree_dirs.contains(&drv) || is_cur_drive;

                ui.horizontal(|ui| {
                    let arrow = if is_open { "▾" } else { "▸" };
                    if ui.small_button(arrow).clicked() {
                        if self.expanded_tree_dirs.contains(&drv) {
                            self.expanded_tree_dirs.remove(&drv);
                        } else {
                            self.expanded_tree_dirs.insert(drv.clone());
                        }
                    }
                    let sel = self.open_archive.is_none() && self.current_dir == drv;
                    if ui.selectable_label(sel, label).clicked() {
                        self.expanded_tree_dirs.insert(drv.clone());
                        self.navigate_to_dir(drv.clone());
                    }
                });

                if is_open {
                    self.draw_tree_children(ui, &drv, 1);
                }
            }
        });
    }

    fn draw_tree_children(&mut self, ui: &mut egui::Ui, dir: &Path, depth: usize) {
        if depth > 4 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut subdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .take(80)
            .collect();
        subdirs.sort();

        ui.indent(dir.to_string_lossy().as_ref(), |ui| {
            for sub in subdirs {
                let name = sub
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let on_path = self.current_dir.starts_with(&sub);
                let expanded = self.expanded_tree_dirs.contains(&sub) || on_path;
                let sel = self.open_archive.is_none() && self.current_dir == sub;

                ui.horizontal(|ui| {
                    let arrow = if expanded { "▾" } else { "▸" };
                    if ui.small_button(arrow).clicked() {
                        if self.expanded_tree_dirs.contains(&sub) {
                            self.expanded_tree_dirs.remove(&sub);
                        } else {
                            self.expanded_tree_dirs.insert(sub.clone());
                        }
                    }
                    if ui.selectable_label(sel, format!("📁 {}", name)).clicked() {
                        self.expanded_tree_dirs.insert(sub.clone());
                        self.navigate_to_dir(sub.clone());
                    }
                });

                if expanded {
                    self.draw_tree_children(ui, &sub, depth + 1);
                }
            }
        });
    }

    fn draw_archive_banner(&mut self, ui: &mut egui::Ui) {
        let Some(arc) = self.open_archive.clone() else {
            return;
        };
        let fmt_name = self
            .archive_meta
            .as_ref()
            .map(|m| m.format_name.clone())
            .unwrap_or_else(|| "Arşiv".to_string());
        let needs_pw = self
            .archive_meta
            .as_ref()
            .map(|m| m.needs_password)
            .unwrap_or(false);
        let name = arc
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let subpath_disp = if self.archive_subpath.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", self.archive_subpath)
        };

        egui::Frame::new()
            .fill(if self.settings.dark_mode {
                Color32::from_rgb(33, 47, 82)
            } else {
                Color32::from_rgb(226, 236, 255)
            })
            .stroke(Stroke::new(1.0, Color32::from_rgb(79, 124, 255)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Vec2::new(10.0, 5.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("📦 {} ({})", name, fmt_name));
                    ui.label(format!("• Konum: {}", subpath_disp));
                    if needs_pw {
                        ui.colored_label(Color32::from_rgb(245, 190, 65), "🔒 Şifreli");
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Klasöre Dön").clicked() {
                            let cur = self.current_dir.clone();
                            self.navigate_to_dir(cur);
                        }
                    });
                });
            });
        ui.add_space(4.0);
    }

    fn draw_file_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut clicked_row: Option<(usize, bool, bool)> = None;
        let mut double_clicked: Option<DisplayRow> = None;
        let mut ctx_action: Option<RowContextAction> = None;

        let rows = self.visible_rows.clone();
        let in_archive = self.open_archive.is_some();

        let sort_hdr = |ui: &mut egui::Ui, label: &str, col: SortCol, sort_col: &mut SortCol, sort_asc: &mut bool| -> bool {
            let arrow = if *sort_col == col {
                if *sort_asc { " ▲" } else { " ▼" }
            } else {
                ""
            };
            if ui
                .selectable_label(*sort_col == col, RichText::new(format!("{}{}", label, arrow)).strong())
                .clicked()
            {
                if *sort_col == col {
                    *sort_asc = !*sort_asc;
                } else {
                    *sort_col = col;
                    *sort_asc = true;
                }
                true
            } else {
                false
            }
        };

        let mut resort = false;
        let default_text_color = ui.visuals().text_color();
        let (mod_ctrl, mod_shift) = ui.input(|i| (i.modifiers.ctrl, i.modifiers.shift));
        let table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .column(Column::remainder().at_least(180.0))
            .column(Column::initial(92.0).at_least(65.0))
            .column(Column::initial(100.0).at_least(65.0))
            .column(Column::initial(145.0).at_least(80.0))
            .column(Column::initial(62.0).at_least(48.0))
            .column(Column::initial(125.0).at_least(80.0));

        table
            .header(24.0, |mut header| {
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Ad", SortCol::Name, &mut self.sort_col, &mut self.sort_asc);
                });
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Boyut", SortCol::Size, &mut self.sort_col, &mut self.sort_asc);
                });
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Sıkıştırılmış", SortCol::CompSize, &mut self.sort_col, &mut self.sort_asc);
                });
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Tür / Yöntem", SortCol::TypeOrMethod, &mut self.sort_col, &mut self.sort_asc);
                });
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Oran", SortCol::Ratio, &mut self.sort_col, &mut self.sort_asc);
                });
                header.col(|ui| {
                    resort |= sort_hdr(ui, "Değiştirme", SortCol::Modified, &mut self.sort_col, &mut self.sort_asc);
                });
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row_ui| {
                    let idx = row_ui.index();
                    let r = &rows[idx];
                    let is_selected = self.selected_ids.contains(&r.full_id);
                    row_ui.set_selected(is_selected);

                    let icon = match r.kind {
                        RowKind::ParentDir => "↩",
                        RowKind::FsDir | RowKind::ArcDir => "📁",
                        RowKind::FsArchive => "📦",
                        RowKind::FsFile | RowKind::ArcFile => {
                            if r.encrypted { "🔒" } else { "📄" }
                        }
                    };
                    let name_color = if r.kind == RowKind::FsArchive {
                        if self.settings.dark_mode {
                            Color32::from_rgb(130, 178, 255)
                        } else {
                            Color32::from_rgb(26, 82, 214)
                        }
                    } else {
                        default_text_color
                    };

                    row_ui.col(|ui| {
                        ui.label(RichText::new(format!("{} {}", icon, r.name)).color(name_color));
                    });
                    row_ui.col(|ui| {
                        let txt = if matches!(r.kind, RowKind::ParentDir | RowKind::FsDir) {
                            String::new()
                        } else {
                            format_size(r.size)
                        };
                        ui.label(txt);
                    });
                    row_ui.col(|ui| {
                        ui.label(r.comp_size.map(format_size).unwrap_or_default());
                    });
                    row_ui.col(|ui| {
                        ui.label(&r.type_label);
                    });
                    row_ui.col(|ui| {
                        let pct = r
                            .ratio_percent()
                            .map(|v| format!("%{:.0}", v))
                            .unwrap_or_default();
                        ui.label(pct);
                    });
                    row_ui.col(|ui| {
                        ui.label(&r.modified);
                    });

                    let resp = row_ui.response();
                    if resp.clicked() {
                        clicked_row = Some((idx, mod_ctrl, mod_shift));
                    }
                    if resp.double_clicked() {
                        double_clicked = Some(r.clone());
                    }
                    resp.context_menu(|ui| {
                        if !self.selected_ids.contains(&r.full_id) && r.kind != RowKind::ParentDir {
                            clicked_row = Some((idx, false, false));
                        }
                        if ui.button("Aç / Görüntüle").clicked() {
                            ui.close();
                            ctx_action = Some(RowContextAction::Open(r.clone()));
                        }
                        if r.kind == RowKind::FsArchive || in_archive {
                            ui.separator();
                            if ui.button("Buraya Çıkar").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::ExtractHere(r.clone()));
                            }
                            if ui.button("Klasöre Çıkart...").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::ExtractDialog(r.clone()));
                            }
                            if ui.button("Bütünlüğü Sına / Doğrula").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::Verify(r.clone()));
                            }
                        }
                        if !in_archive && r.kind != RowKind::ParentDir {
                            ui.separator();
                            if ui.button("Arşive Ekle... (Ayarlar / Parola)").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::AddDialog);
                            }
                            if ui.button("Hızlı Paketle (.ugr)").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::QuickPack(CreateFormat::Ugr));
                            }
                            if ui.button("Hızlı Paketle (.zip)").clicked() {
                                ui.close();
                                ctx_action = Some(RowContextAction::QuickPack(CreateFormat::Zip));
                            }
                            ui.separator();
                            if ui.button("Windows Gezgininde Göster").clicked() {
                                ui.close();
                                dialogs::reveal_in_explorer(Path::new(&r.full_id));
                            }
                        }
                    });
                });
            });

        if resort {
            self.rebuild_visible_rows();
        }

        if let Some((idx, ctrl, shift)) = clicked_row {
            let clicked_id = self.visible_rows[idx].full_id.clone();
            if shift {
                if let Some(anchor) = self.last_clicked_idx {
                    let lo = anchor.min(idx);
                    let hi = anchor.max(idx);
                    if !ctrl {
                        self.selected_ids.clear();
                    }
                    for j in lo..=hi {
                        if self.visible_rows[j].kind != RowKind::ParentDir {
                            self.selected_ids.insert(self.visible_rows[j].full_id.clone());
                        }
                    }
                }
            } else if ctrl {
                if self.selected_ids.contains(&clicked_id) {
                    self.selected_ids.remove(&clicked_id);
                } else if self.visible_rows[idx].kind != RowKind::ParentDir {
                    self.selected_ids.insert(clicked_id);
                }
                self.last_clicked_idx = Some(idx);
            } else {
                self.selected_ids.clear();
                if self.visible_rows[idx].kind != RowKind::ParentDir {
                    self.selected_ids.insert(clicked_id);
                }
                self.last_clicked_idx = Some(idx);
            }
        }

        if let Some(row) = double_clicked {
            self.activate_row(ctx, &row);
        }

        if let Some(act) = ctx_action {
            match act {
                RowContextAction::Open(row) => self.activate_row(ctx, &row),
                RowContextAction::ExtractHere(row) => {
                    if row.kind == RowKind::FsArchive {
                        self.selected_ids.clear();
                        self.selected_ids.insert(row.full_id);
                    }
                    self.trigger_extract_here_action(ctx);
                }
                RowContextAction::ExtractDialog(row) => {
                    if row.kind == RowKind::FsArchive {
                        self.open_extract_dialog(PathBuf::from(row.full_id));
                    } else if let Some(arc) = self.open_archive.clone() {
                        self.open_extract_dialog(arc);
                    }
                }
                RowContextAction::Verify(row) => {
                    if row.kind == RowKind::FsArchive {
                        self.start_verify_job(ctx, PathBuf::from(row.full_id), None);
                    } else {
                        self.trigger_verify_action(ctx);
                    }
                }
                RowContextAction::AddDialog => self.trigger_add_action(),
                RowContextAction::QuickPack(fmt) => {
                    let sel = self.selected_fs_paths();
                    if !sel.is_empty() {
                        let out = make_unique_path(compute_smart_archive_dest(&sel, fmt));
                        self.auto_close_on_success = false;
                        self.start_create_job(
                            ctx,
                            out,
                            fmt,
                            sel,
                            None,
                            self.settings.level,
                            self.settings.open_after_done,
                        );
                    }
                }
            }
        }
    }

    fn draw_status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let color = match self.status_tone {
                StatusTone::Normal => ui.visuals().text_color(),
                StatusTone::Success => Color32::from_rgb(72, 212, 134),
                StatusTone::Error => Color32::from_rgb(246, 104, 104),
            };
            ui.colored_label(color, &self.status_text);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.busy {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("İptal (Esc)").color(Color32::WHITE))
                                .fill(Color32::from_rgb(214, 58, 68)),
                        )
                        .clicked()
                    {
                        if let Some(flag) = &self.cancel_flag {
                            flag.store(true, Ordering::Relaxed);
                        }
                        self.auto_close_on_success = false;
                    }
                    let (pct, detail) = match &self.progress_last {
                        Some(p) if p.total_bytes > 0 => (
                            (p.percent / 100.0).clamp(0.0, 1.0),
                            format!(
                                "{} ({} / {})",
                                p.current_item,
                                format_size(p.processed_bytes),
                                format_size(p.total_bytes)
                            ),
                        ),
                        Some(p) => ((p.percent / 100.0).clamp(0.0, 1.0), p.current_item.clone()),
                        None => (0.15, "Hazırlanıyor...".to_string()),
                    };
                    ui.add(
                        egui::ProgressBar::new(pct)
                            .desired_width(220.0)
                            .show_percentage()
                            .text(detail),
                    );
                } else {
                    let sel_count = self
                        .visible_rows
                        .iter()
                        .filter(|r| {
                            r.kind != RowKind::ParentDir && self.selected_ids.contains(&r.full_id)
                        })
                        .count();
                    let total_items = self
                        .visible_rows
                        .iter()
                        .filter(|r| r.kind != RowKind::ParentDir)
                        .count();
                    let sel_bytes: u64 = self
                        .visible_rows
                        .iter()
                        .filter(|r| {
                            r.kind != RowKind::ParentDir && self.selected_ids.contains(&r.full_id)
                        })
                        .map(|r| r.size)
                        .sum();
                    if sel_count > 0 {
                        ui.label(format!(
                            "{} / {} öğe seçili ({})",
                            sel_count,
                            total_items,
                            format_size(sel_bytes)
                        ));
                    } else {
                        ui.label(format!("{} öğe", total_items));
                    }
                }
            });
        });
    }

    fn draw_modals(&mut self, ctx: &egui::Context) {
        self.draw_add_modal(ctx);
        self.draw_overwrite_modal(ctx);
        self.draw_extract_modal(ctx);
        self.draw_password_modal(ctx);
        self.draw_info_modal(ctx);
        self.draw_help_modal(ctx);
    }

    fn draw_add_modal(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.add_dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut start_pack = false;

        egui::Window::new("Arşiv Adı ve Parametreleri")
            .collapsible(false)
            .resizable(true)
            .default_width(500.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("Girdiler: {} öğe", dlg.inputs.len()));
                    if ui.button("+ Dosya").clicked() {
                        let picked = unsafe {
                            dialogs::pick_multiple_files(ptr::null_mut(), Some(&self.current_dir))
                        };
                        for p in picked {
                            if !dlg.inputs.contains(&p) {
                                dlg.inputs.push(p);
                            }
                        }
                    }
                    if ui.button("+ Klasör").clicked() {
                        let picked = unsafe {
                            dialogs::pick_folders_modern(
                                ptr::null_mut(),
                                "Paketlenecek klasörleri seç",
                                "Ekle",
                                Some(&self.current_dir),
                                true,
                            )
                        };
                        for p in picked {
                            if !dlg.inputs.contains(&p) {
                                dlg.inputs.push(p);
                            }
                        }
                    }
                    if ui.button("Panodan Ekle").clicked() {
                        let pasted = unsafe { dialogs::read_clipboard_files(ptr::null_mut()) };
                        for p in pasted {
                            if !dlg.inputs.contains(&p) {
                                dlg.inputs.push(p);
                            }
                        }
                    }
                });

                egui::ScrollArea::vertical().max_height(80.0).show(ui, |ui| {
                    for p in &dlg.inputs {
                        let tag = if p.is_dir() { "📁" } else { "📄" };
                        ui.label(format!("{} {}", tag, p.display()));
                    }
                });

                ui.separator();
                ui.label("Hedef Arşiv Dosyası:");
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [ui.available_width() - 78.0, 22.0],
                        egui::TextEdit::singleline(&mut dlg.dest_path),
                    );
                    if ui.button("Gözat...").clicked() {
                        let cur = PathBuf::from(dlg.dest_path.trim());
                        if let Some(chosen) = unsafe {
                            dialogs::pick_save_archive(
                                ptr::null_mut(),
                                Some(&cur),
                                Some(&self.current_dir),
                                dlg.format.extension(),
                            )
                        } {
                            dlg.dest_path = chosen.to_string_lossy().into_owned();
                        }
                    }
                });

                ui.add_space(6.0);
                ui.label("Arşiv Biçimi:");
                ui.horizontal_wrapped(|ui| {
                    for fmt in CreateFormat::ALL {
                        if ui
                            .selectable_label(dlg.format == fmt, fmt.short_name())
                            .on_hover_text(fmt.label())
                            .clicked()
                        {
                            dlg.format = fmt;
                            let cur = PathBuf::from(dlg.dest_path.trim());
                            dlg.dest_path = formats::replace_archive_extension(&cur, fmt.extension())
                                .to_string_lossy()
                                .into_owned();
                        }
                    }
                });

                ui.add_space(6.0);
                ui.label("Sıkıştırma Yöntemi:");
                ui.horizontal(|ui| {
                    for (lvl, name) in [
                        (CompressionLevel::Store, "Yok (Depola)"),
                        (CompressionLevel::Fast, "Hızlı"),
                        (CompressionLevel::Normal, "Normal"),
                        (CompressionLevel::Max, "Maksimum"),
                    ] {
                        ui.selectable_value(&mut dlg.level, lvl, name);
                    }
                });

                ui.add_space(6.0);
                if dlg.format.supports_password() {
                    ui.horizontal(|ui| {
                        ui.label("Parola (isteğe bağlı):");
                        ui.add_sized(
                            [220.0, 22.0],
                            egui::TextEdit::singleline(&mut dlg.password)
                                .password(!dlg.show_password),
                        );
                        if ui
                            .button(if dlg.show_password { "Gizle" } else { "Göster" })
                            .clicked()
                        {
                            dlg.show_password = !dlg.show_password;
                        }
                    });
                } else {
                    ui.colored_label(
                        ui.visuals().weak_text_color(),
                        "Not: TAR biçimleri parola şifrelemesini desteklemez (şifreleme için UGR, ZIP veya 7Z seç).",
                    );
                }

                ui.checkbox(&mut dlg.open_after_done, "İşlem bitince klasörü aç");
                ui.separator();

                ui.horizontal(|ui| {
                    if ui.button("Tamam (Paketle)").clicked()
                        || ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        start_pack = true;
                    }
                    if ui.button("İptal").clicked() {
                        keep = false;
                    }
                });
            });

        if start_pack {
            let mut out = PathBuf::from(dlg.dest_path.trim());
            if out.as_os_str().is_empty() {
                out = compute_smart_archive_dest(&dlg.inputs, dlg.format);
            }
            self.settings.level = dlg.level;
            self.settings.open_after_done = dlg.open_after_done;
            self.persist_settings();

            if out.exists() {
                self.overwrite_confirm = Some((dlg, out));
                return;
            }
            let pw = if dlg.format.supports_password() && !dlg.password.is_empty() {
                Some(dlg.password)
            } else {
                None
            };
            self.auto_close_on_success = false;
            self.start_create_job(
                ctx,
                out,
                dlg.format,
                dlg.inputs,
                pw,
                dlg.level,
                dlg.open_after_done,
            );
        } else if keep {
            self.add_dialog = Some(dlg);
        }
    }

    fn draw_overwrite_modal(&mut self, ctx: &egui::Context) {
        let Some((dlg, out)) = self.overwrite_confirm.take() else {
            return;
        };
        let mut decision: Option<bool> = None;

        egui::Window::new("Dosya Zaten Var")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(format!("'{}' dosyası zaten var. Üzerine yazılsın mı?", out.display()));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Üzerine Yaz").clicked() {
                        decision = Some(true);
                    }
                    if ui.button("Vazgeç").clicked() {
                        decision = Some(false);
                    }
                });
            });

        match decision {
            Some(true) => {
                let pw = if dlg.format.supports_password() && !dlg.password.is_empty() {
                    Some(dlg.password)
                } else {
                    None
                };
                self.auto_close_on_success = false;
                self.start_create_job(
                    ctx,
                    out,
                    dlg.format,
                    dlg.inputs,
                    pw,
                    dlg.level,
                    dlg.open_after_done,
                );
            }
            Some(false) => {
                self.add_dialog = Some(dlg);
            }
            None => {
                self.overwrite_confirm = Some((dlg, out));
            }
        }
    }

    fn draw_extract_modal(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.extract_dialog.take() else {
            return;
        };
        let mut keep = true;
        let mut start_ext = false;

        egui::Window::new("Çıkarma Yolu ve Seçenekleri")
            .collapsible(false)
            .resizable(true)
            .default_width(480.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.strong(format!(
                    "Arşiv: {}",
                    dlg.archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ));
                ui.separator();

                ui.label("Hedef Klasör:");
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [ui.available_width() - 78.0, 22.0],
                        egui::TextEdit::singleline(&mut dlg.dest_dir),
                    );
                    if ui.button("Gözat...").clicked() {
                        let start = PathBuf::from(dlg.dest_dir.trim());
                        let picked = unsafe {
                            dialogs::pick_folders_modern(
                                ptr::null_mut(),
                                "Dosyaların çıkarılacağı klasörü seç",
                                "Hedef Seç",
                                start.parent().or(Some(&self.current_dir)),
                                false,
                            )
                        };
                        if let Some(mut chosen) = picked.into_iter().next() {
                            if dlg.to_subfolder {
                                let stem = formats::archive_stem(&dlg.archive_path);
                                if chosen
                                    .file_name()
                                    .map(|n| n.to_string_lossy() != stem)
                                    .unwrap_or(true)
                                {
                                    chosen = chosen.join(stem);
                                }
                            }
                            dlg.dest_dir = chosen.to_string_lossy().into_owned();
                        }
                    }
                });

                if ui
                    .checkbox(&mut dlg.to_subfolder, "Arşiv adıyla alt klasöre çıkar")
                    .changed()
                {
                    let stem = formats::archive_stem(&dlg.archive_path);
                    let cur = PathBuf::from(dlg.dest_dir.trim());
                    if dlg.to_subfolder {
                        if cur
                            .file_name()
                            .map(|n| n.to_string_lossy() != stem)
                            .unwrap_or(true)
                        {
                            dlg.dest_dir = cur.join(stem).to_string_lossy().into_owned();
                        }
                    } else if cur
                        .file_name()
                        .map(|n| n.to_string_lossy() == stem)
                        .unwrap_or(false)
                    {
                        if let Some(par) = cur.parent() {
                            dlg.dest_dir = par.to_string_lossy().into_owned();
                        }
                    }
                }

                if !dlg.selected_entries.is_empty() {
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut dlg.only_selected, false, "Tüm arşivi çıkart");
                        ui.radio_value(
                            &mut dlg.only_selected,
                            true,
                            format!("Yalnızca seçili öğeler ({})", dlg.selected_entries.len()),
                        );
                    });
                }

                ui.horizontal(|ui| {
                    ui.label("Parola (varsa):");
                    ui.add_sized(
                        [220.0, 22.0],
                        egui::TextEdit::singleline(&mut dlg.password).password(!dlg.show_password),
                    );
                    if ui
                        .button(if dlg.show_password { "Gizle" } else { "Göster" })
                        .clicked()
                    {
                        dlg.show_password = !dlg.show_password;
                    }
                });

                ui.checkbox(&mut dlg.open_after_done, "İşlem bitince klasörü aç");
                ui.separator();

                ui.horizontal(|ui| {
                    if ui.button("Tamam (Çıkart)").clicked()
                        || ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        start_ext = true;
                    }
                    if ui.button("İptal").clicked() {
                        keep = false;
                    }
                });
            });

        if start_ext {
            let dest = PathBuf::from(dlg.dest_dir.trim());
            self.settings.extract_to_subfolder = dlg.to_subfolder;
            self.settings.open_after_done = dlg.open_after_done;
            self.persist_settings();

            let pw = if dlg.password.is_empty() {
                None
            } else {
                Some(dlg.password)
            };
            let sel = if dlg.only_selected && !dlg.selected_entries.is_empty() {
                Some(dlg.selected_entries)
            } else {
                None
            };
            self.start_extract_job(
                ctx,
                dlg.archive_path,
                dest,
                pw,
                sel,
                dlg.open_after_done,
                false,
            );
        } else if keep {
            self.extract_dialog = Some(dlg);
        }
    }

    fn draw_password_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.password_modal.take() else {
            return;
        };
        let mut keep = true;
        let mut submit = false;

        egui::Window::new("Parola Gerekli")
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(&modal.hint);
                ui.label(format!(
                    "Arşiv: {}",
                    modal
                        .archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let resp = ui.add_sized(
                        [240.0, 22.0],
                        egui::TextEdit::singleline(&mut modal.password)
                            .password(!modal.show_password),
                    );
                    resp.request_focus();
                    if ui
                        .button(if modal.show_password { "Gizle" } else { "Göster" })
                        .clicked()
                    {
                        modal.show_password = !modal.show_password;
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Tamam").clicked()
                        || ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        submit = true;
                    }
                    if ui.button("İptal").clicked() {
                        keep = false;
                        self.auto_close_on_success = false;
                    }
                });
            });

        if submit {
            let pw = if modal.password.is_empty() {
                None
            } else {
                Some(modal.password)
            };
            match modal.action {
                PasswordAction::OpenArchive => self.start_open_archive(ctx, modal.archive_path, pw),
                PasswordAction::Extract {
                    dest_dir,
                    selected,
                    open_folder,
                    auto_close,
                } => self.start_extract_job(
                    ctx,
                    modal.archive_path,
                    dest_dir,
                    pw,
                    selected,
                    open_folder,
                    auto_close,
                ),
                PasswordAction::Verify => self.start_verify_job(ctx, modal.archive_path, pw),
                PasswordAction::PreviewEntry(entry) => {
                    self.start_preview_entry(ctx, modal.archive_path, entry, pw)
                }
            }
        } else if keep {
            self.password_modal = Some(modal);
        }
    }

    fn draw_info_modal(&mut self, ctx: &egui::Context) {
        if !self.show_info_modal {
            return;
        }
        let mut open = true;
        egui::Window::new("Arşiv Bilgisi")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                if let (Some(path), Some(meta)) = (&self.open_archive, &self.archive_meta) {
                    let orig_sum: u64 = self.archive_entries.iter().map(|e| e.orig_size).sum();
                    let file_cnt = self.archive_entries.iter().filter(|e| !e.is_dir).count();
                    let dir_cnt = self.archive_entries.iter().filter(|e| e.is_dir).count();
                    let ratio = if orig_sum > 0 {
                        (meta.archive_bytes as f64 / orig_sum as f64) * 100.0
                    } else {
                        100.0
                    };
                    ui.label(format!("Dosya: {}", path.display()));
                    ui.separator();
                    ui.label(format!("Biçim: {}", meta.format_name));
                    ui.label(format!("Arşiv Boyutu: {}", format_size(meta.archive_bytes)));
                    ui.label(format!("Sıkıştırılmamış Boyut: {}", format_size(orig_sum)));
                    ui.label(format!("Oran: %{:.1}", ratio));
                    ui.label(format!("Dosya / Klasör: {} dosya, {} klasör", file_cnt, dir_cnt));
                    ui.label(format!(
                        "Şifreleme: {}",
                        if meta.needs_password { "Var (Parolalı)" } else { "Yok / Oto" }
                    ));
                }
            });
        if !open {
            self.show_info_modal = false;
        }
    }

    fn draw_help_modal(&mut self, ctx: &egui::Context) {
        if !self.show_help_modal {
            return;
        }
        let mut open = true;
        egui::Window::new("Desteklenen Formatlar ve Kısayollar")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(470.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.strong("Oluşturma & Açma:");
                ui.label("• .ugr (Zstd 1.6 + PPMd8 + LZMA2 + Argon2id + BLAKE3)");
                ui.label("• .zip (AES-256 / Deflate / Store), .7z (LZMA2 + AES-256)");
                ui.label("• .tar.zst, .tar.gz, .tar.xz, .tar.bz2, .tar");
                ui.add_space(6.0);
                ui.strong("Açma / Listeleme / Doğrulama:");
                ui.label("• .rar / .rar5 (şifreli ve çok parçalı dahil), .cab, .gz, .bz2, .xz, .zst, .arj, .lha, .ace, .jar, .zoo ve 30+ biçim");
                ui.add_space(6.0);
                ui.strong("Klavye Kısayolları:");
                ui.label("• Alt+A: Arşive Ekle   • Alt+E: Çıkart   • Alt+T: Sına/Doğrula");
                ui.label("• Alt+I: Arşiv Bilgisi • Ctrl+O: Arşiv Aç • Ctrl+T: Klasör Ağacı");
                ui.label("• Ctrl+A: Tümünü Seç   • Ctrl+V: Panodan Ekle • Backspace: Üst Klasör");
                ui.label("• Enter: Aç / Onayla   • F5: Yenile       • Esc: İptal / Kapat");
            });
        if !open {
            self.show_help_modal = false;
        }
    }
}

enum RowContextAction {
    Open(DisplayRow),
    ExtractHere(DisplayRow),
    ExtractDialog(DisplayRow),
    Verify(DisplayRow),
    AddDialog,
    QuickPack(CreateFormat),
}

// ============================================================================
// 6. BASLATICI
// ============================================================================

pub fn run(mode: LaunchMode) {
    if try_forward_to_running_instance(&mode) {
        return;
    }

    let h_run = unsafe {
        let run_name = to_wide("Local\\UGRArchiver_Running_v6");
        ipc_win32::CreateMutexW(ptr::null(), 0, run_name.as_ptr())
    };
    let guard = RunningGuard(h_run);

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1020.0, 660.0])
        .with_min_inner_size([720.0, 480.0])
        .with_title("UGR Arşivleyici v6");

    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport,
        ..Default::default()
    };

    let _ = eframe::run_native(
        "UGR Arşivleyici v6",
        native_options,
        Box::new(move |cc| Ok(Box::new(WinRarApp::new(cc, mode, guard)))),
    );
}
