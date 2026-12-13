use crate::compress::CompressionLevel;
use std::path::{Path, PathBuf};
use std::ptr;

// ============================================================================
// 1. WIN32 REGISTRY VE SHELL API BAGLANTILARI
// ============================================================================

#[allow(non_snake_case, non_camel_case_types)]
mod reg_api {
    use std::ffi::c_void;

    pub type HKEY = *mut c_void;
    pub type HMODULE = *mut c_void;

    pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
    pub const KEY_READ: u32 = 0x0002_0019;
    pub const KEY_WRITE: u32 = 0x0002_0006;
    pub const REG_SZ: u32 = 1;
    pub const REG_DWORD: u32 = 4;
    pub const ERROR_SUCCESS: i32 = 0;
    pub const ERROR_FILE_NOT_FOUND: i32 = 2;
    pub const ERROR_PATH_NOT_FOUND: i32 = 3;

    #[link(name = "advapi32")]
    extern "system" {
        pub fn RegCreateKeyExW(
            hKey: HKEY,
            lpSubKey: *const u16,
            Reserved: u32,
            lpClass: *mut u16,
            dwOptions: u32,
            samDesired: u32,
            lpSecurityAttributes: *const c_void,
            phkResult: *mut HKEY,
            lpdwDisposition: *mut u32,
        ) -> i32;
        pub fn RegOpenKeyExW(
            hKey: HKEY,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut HKEY,
        ) -> i32;
        pub fn RegCloseKey(hKey: HKEY) -> i32;
        pub fn RegSetValueExW(
            hKey: HKEY,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        pub fn RegQueryValueExW(
            hKey: HKEY,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LoadLibraryW(lpLibFileName: *const u16) -> HMODULE;
        pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const c_void;
    }

    #[link(name = "shell32")]
    extern "system" {
        pub fn SHChangeNotify(
            wEventId: i32,
            uFlags: u32,
            dwItem1: *const c_void,
            dwItem2: *const c_void,
        );
    }
}

use reg_api::*;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn set_reg_sz(subkey: &str, name: Option<&str>, val: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        subkey_w.as_ptr(),
        0,
        ptr::null_mut(),
        0,
        KEY_WRITE,
        ptr::null(),
        &mut hkey,
        ptr::null_mut(),
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("Kayit defteri anahtari acilamadi ({}): {}", rc, subkey));
    }
    let val_w = to_wide(val);
    let name_w = name.map(to_wide);
    let name_ptr = name_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    let byte_len = (val_w.len() * 2) as u32;
    let rc2 = RegSetValueExW(
        hkey,
        name_ptr,
        0,
        REG_SZ,
        val_w.as_ptr() as *const u8,
        byte_len,
    );
    RegCloseKey(hkey);
    if rc2 != ERROR_SUCCESS {
        return Err(format!("Kayit degeri yazilamadi ({}): {}", rc2, subkey));
    }
    Ok(())
}

unsafe fn set_reg_dword(subkey: &str, name: &str, val: u32) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        subkey_w.as_ptr(),
        0,
        ptr::null_mut(),
        0,
        KEY_WRITE,
        ptr::null(),
        &mut hkey,
        ptr::null_mut(),
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("Kayit defteri anahtari acilamadi ({}): {}", rc, subkey));
    }
    let name_w = to_wide(name);
    let bytes = val.to_le_bytes();
    let rc2 = RegSetValueExW(hkey, name_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4);
    RegCloseKey(hkey);
    if rc2 != ERROR_SUCCESS {
        return Err(format!("DWORD yazilamadi ({}): {}", rc2, subkey));
    }
    Ok(())
}

unsafe fn get_reg_sz(subkey: &str, name: &str) -> Option<String> {
    let subkey_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS
    {
        return None;
    }
    let name_w = to_wide(name);
    let mut typ: u32 = 0;
    let mut bytes: u32 = 0;
    let rc = RegQueryValueExW(
        hkey,
        name_w.as_ptr(),
        ptr::null_mut(),
        &mut typ,
        ptr::null_mut(),
        &mut bytes,
    );
    if rc != ERROR_SUCCESS || typ != REG_SZ || bytes < 2 {
        RegCloseKey(hkey);
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize + 1) / 2];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let rc2 = RegQueryValueExW(
        hkey,
        name_w.as_ptr(),
        ptr::null_mut(),
        &mut typ,
        buf.as_mut_ptr() as *mut u8,
        &mut actual_bytes,
    );
    RegCloseKey(hkey);
    if rc2 != ERROR_SUCCESS || typ != REG_SZ {
        return None;
    }
    let wchar_len = (actual_bytes as usize) / 2;
    let end = buf[..wchar_len.min(buf.len())]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(wchar_len.min(buf.len()));
    Some(String::from_utf16_lossy(&buf[..end]))
}

unsafe fn get_reg_dword(subkey: &str, name: &str) -> Option<u32> {
    let subkey_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS
    {
        return None;
    }
    let name_w = to_wide(name);
    let mut typ: u32 = 0;
    let mut buf = [0u8; 4];
    let mut bytes: u32 = 4;
    let rc = RegQueryValueExW(
        hkey,
        name_w.as_ptr(),
        ptr::null_mut(),
        &mut typ,
        buf.as_mut_ptr(),
        &mut bytes,
    );
    RegCloseKey(hkey);
    if rc == ERROR_SUCCESS && typ == REG_DWORD && bytes == 4 {
        Some(u32::from_le_bytes(buf))
    } else {
        None
    }
}

unsafe fn reg_key_exists(subkey: &str) -> bool {
    let subkey_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) == ERROR_SUCCESS
    {
        RegCloseKey(hkey);
        true
    } else {
        false
    }
}

unsafe fn delete_reg_tree(subkey: &str) -> Result<(), String> {
    let dll = to_wide("advapi32.dll");
    let module = LoadLibraryW(dll.as_ptr());
    if module.is_null() {
        return Err("advapi32.dll yuklenemedi".to_string());
    }
    let proc = GetProcAddress(module, b"RegDeleteTreeW\0".as_ptr());
    if proc.is_null() {
        return Err("RegDeleteTreeW bulunamadi".to_string());
    }
    type RegDeleteTreeFn = unsafe extern "system" fn(HKEY, *const u16) -> i32;
    let func: RegDeleteTreeFn = std::mem::transmute(proc);
    let subkey_w = to_wide(subkey);
    let rc = func(HKEY_CURRENT_USER, subkey_w.as_ptr());
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("Kayit agaci silinemedi ({}): {}", rc, subkey))
    }
}

// ============================================================================
// 2. KULLANICI TERCIHLERI (HKCU\Software\UGRArchiver)
// ============================================================================

const SETTINGS_KEY: &str = "Software\\UGRArchiver";

#[derive(Clone, Debug)]
pub struct UserSettings {
    pub dark_mode: bool,
    pub level: CompressionLevel,
    pub open_after_done: bool,
    pub extract_to_subfolder: bool,
    pub show_folder_tree: bool,
    pub last_dir: Option<PathBuf>,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            level: CompressionLevel::Normal,
            open_after_done: true,
            extract_to_subfolder: true,
            show_folder_tree: true,
            last_dir: None,
        }
    }
}

pub fn load_settings() -> UserSettings {
    let mut s = UserSettings::default();
    unsafe {
        if let Some(v) = get_reg_dword(SETTINGS_KEY, "DarkMode") {
            s.dark_mode = v != 0;
        }
        if let Some(v) = get_reg_dword(SETTINGS_KEY, "CompressionLevel") {
            s.level = match v {
                0 => CompressionLevel::Store,
                1 => CompressionLevel::Fast,
                3 => CompressionLevel::Max,
                _ => CompressionLevel::Normal,
            };
        }
        if let Some(v) = get_reg_dword(SETTINGS_KEY, "OpenAfterDone") {
            s.open_after_done = v != 0;
        }
        if let Some(v) = get_reg_dword(SETTINGS_KEY, "ExtractToSubfolder") {
            s.extract_to_subfolder = v != 0;
        }
        if let Some(v) = get_reg_dword(SETTINGS_KEY, "ShowFolderTree") {
            s.show_folder_tree = v != 0;
        }
        if let Some(dir) = get_reg_sz(SETTINGS_KEY, "LastDir") {
            let p = PathBuf::from(dir);
            if p.is_dir() {
                s.last_dir = Some(p);
            }
        }
    }
    s
}

pub fn save_settings(s: &UserSettings) {
    let lvl_num = match s.level {
        CompressionLevel::Store => 0,
        CompressionLevel::Fast => 1,
        CompressionLevel::Normal => 2,
        CompressionLevel::Max => 3,
    };
    unsafe {
        let _ = set_reg_dword(SETTINGS_KEY, "DarkMode", if s.dark_mode { 1 } else { 0 });
        let _ = set_reg_dword(SETTINGS_KEY, "CompressionLevel", lvl_num);
        let _ = set_reg_dword(
            SETTINGS_KEY,
            "OpenAfterDone",
            if s.open_after_done { 1 } else { 0 },
        );
        let _ = set_reg_dword(
            SETTINGS_KEY,
            "ExtractToSubfolder",
            if s.extract_to_subfolder { 1 } else { 0 },
        );
        let _ = set_reg_dword(
            SETTINGS_KEY,
            "ShowFolderTree",
            if s.show_folder_tree { 1 } else { 0 },
        );
        if let Some(dir) = &s.last_dir {
            let _ = set_reg_sz(SETTINGS_KEY, Some("LastDir"), &dir.to_string_lossy());
        }
    }
}

// ============================================================================
// 3. WINDOWS EXPLORER BASAMAKLI SAG-TIK MENUSU VE .UGR DOSYA ILISKISI
// ============================================================================

const FILE_PACK_KEY: &str = "Software\\Classes\\*\\shell\\UGRPack";
const DIR_PACK_KEY: &str = "Software\\Classes\\Directory\\shell\\UGRPack";
const ARCHIVE_MENU_KEY: &str = "Software\\Classes\\UGR.Archive\\shell\\UGRArchive";
const ARCHIVE_ASSOC_EXTS: [&str; 10] = [
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab",
];

pub fn is_shell_integrated() -> bool {
    unsafe {
        reg_key_exists(FILE_PACK_KEY)
            && reg_key_exists(DIR_PACK_KEY)
            && reg_key_exists(ARCHIVE_MENU_KEY)
    }
}

unsafe fn register_subcommand(
    parent_shell_key: &str,
    sub_name: &str,
    label: &str,
    icon_spec: &str,
    command_line: &str,
) -> Result<(), String> {
    let key = format!("{}\\{}", parent_shell_key, sub_name);
    set_reg_sz(&key, Some("MUIVerb"), label)?;
    set_reg_sz(&key, Some("Icon"), icon_spec)?;
    set_reg_sz(&format!("{}\\command", key), None, command_line)?;
    Ok(())
}

unsafe fn register_pack_cascade(base_key: &str, exe_str: &str, icon_spec: &str, exclude_ugr: bool) -> Result<(), String> {
    let _ = delete_reg_tree(base_key);
    set_reg_sz(base_key, Some("MUIVerb"), "UGR Arşivleyici")?;
    set_reg_sz(base_key, Some("Icon"), icon_spec)?;
    set_reg_sz(base_key, Some("SubCommands"), "")?;
    if exclude_ugr {
        set_reg_sz(
            base_key,
            Some("AppliesTo"),
            "NOT System.FileExtension:=\".ugr\"",
        )?;
    }

    let shell_key = format!("{}\\shell", base_key);
    register_subcommand(
        &shell_key,
        "01_QuickPack",
        "Hızlı Paketle (.ugr)",
        icon_spec,
        &format!("\"{}\" --quick-pack \"%1\"", exe_str),
    )?;
    register_subcommand(
        &shell_key,
        "02_MaxPack",
        "Maksimum Sıkıştır (.ugr)",
        icon_spec,
        &format!("\"{}\" --quick-pack-max \"%1\"", exe_str),
    )?;
    register_subcommand(
        &shell_key,
        "03_QuickZip",
        "ZIP Olarak Paketle (.zip)",
        icon_spec,
        &format!("\"{}\" --quick-pack-zip \"%1\"", exe_str),
    )?;
    register_subcommand(
        &shell_key,
        "04_PackUI",
        "Arşive Ekle (Ayarlar / Format / Parola)...",
        icon_spec,
        &format!("\"{}\" --pack-ui \"%1\"", exe_str),
    )?;
    Ok(())
}

unsafe fn register_archive_cascade(base_key: &str, exe_str: &str, icon_spec: &str) -> Result<(), String> {
    let _ = delete_reg_tree(base_key);
    set_reg_sz(base_key, Some("MUIVerb"), "UGR Arşivleyici")?;
    set_reg_sz(base_key, Some("Icon"), icon_spec)?;
    set_reg_sz(base_key, Some("SubCommands"), "")?;

    let arc_shell = format!("{}\\shell", base_key);
    register_subcommand(
        &arc_shell,
        "01_ExtractHere",
        "Buraya Çıkar",
        icon_spec,
        &format!("\"{}\" --extract-here \"%1\"", exe_str),
    )?;
    register_subcommand(
        &arc_shell,
        "02_ExtractFolder",
        "Klasöre Çıkar (Alt Klasör)",
        icon_spec,
        &format!("\"{}\" --extract-folder \"%1\"", exe_str),
    )?;
    register_subcommand(
        &arc_shell,
        "03_OpenUI",
        "UGR Arşivleyici ile Aç",
        icon_spec,
        &format!("\"{}\" --open \"%1\"", exe_str),
    )?;
    register_subcommand(
        &arc_shell,
        "04_Verify",
        "Bütünlüğü Doğrula / Sına",
        icon_spec,
        &format!("\"{}\" --verify \"%1\"", exe_str),
    )?;
    Ok(())
}

pub fn register_shell_integration(exe_path: &Path) -> Result<(), String> {
    let exe_str = exe_path.to_string_lossy();
    let icon_spec = format!("\"{}\",0", exe_str);

    unsafe {
        // Eski tekli sag-tik anahtarlarini temizle
        let _ = delete_reg_tree("Software\\Classes\\*\\shell\\PackWithUGR");
        let _ = delete_reg_tree("Software\\Classes\\Directory\\shell\\PackWithUGR");

        // .ugr dosya uzantisi ve cift-tik iliskisi
        set_reg_sz("Software\\Classes\\.ugr", None, "UGR.Archive")?;
        set_reg_sz("Software\\Classes\\UGR.Archive", None, "UGR Şifreli Arşiv")?;
        set_reg_sz(
            "Software\\Classes\\UGR.Archive\\DefaultIcon",
            None,
            &icon_spec,
        )?;
        set_reg_sz(
            "Software\\Classes\\UGR.Archive\\shell\\open\\command",
            None,
            &format!("\"{}\" --open \"%1\"", exe_str),
        )?;

        // Dosya ve klasorler icin basamakli paketleme menusu
        register_pack_cascade(FILE_PACK_KEY, &exe_str, &icon_spec, true)?;
        register_pack_cascade(DIR_PACK_KEY, &exe_str, &icon_spec, false)?;

        // .ugr ve populer arsiv formatlari icin basamakli cikarma / dogrulama menusu
        register_archive_cascade(ARCHIVE_MENU_KEY, &exe_str, &icon_spec)?;
        for ext in ARCHIVE_ASSOC_EXTS {
            let assoc_key = format!(
                "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\UGRArchive",
                ext
            );
            register_archive_cascade(&assoc_key, &exe_str, &icon_spec)?;
        }

        SHChangeNotify(0x0800_0000, 0, ptr::null(), ptr::null());
    }
    Ok(())
}

pub fn unregister_shell_integration() -> Result<(), String> {
    unsafe {
        delete_reg_tree(FILE_PACK_KEY)?;
        delete_reg_tree("Software\\Classes\\*\\shell\\PackWithUGR")?;
        delete_reg_tree(DIR_PACK_KEY)?;
        delete_reg_tree("Software\\Classes\\Directory\\shell\\PackWithUGR")?;
        delete_reg_tree(ARCHIVE_MENU_KEY)?;
        for ext in ARCHIVE_ASSOC_EXTS {
            let assoc_key = format!(
                "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\UGRArchive",
                ext
            );
            delete_reg_tree(&assoc_key)?;
        }
        SHChangeNotify(0x0800_0000, 0, ptr::null(), ptr::null());
    }
    Ok(())
}
