#![allow(dead_code)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;

#[allow(non_snake_case, non_camel_case_types)]
mod dlg_api {
    use std::ffi::c_void;

    pub type HWND = *mut c_void;
    pub type HINSTANCE = *mut c_void;
    pub type HMODULE = *mut c_void;
    pub type HRESULT = i32;

    pub const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    pub const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    pub const OFN_ALLOWMULTISELECT: u32 = 0x0000_0200;
    pub const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    pub const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    pub const OFN_EXPLORER: u32 = 0x0008_0000;

    pub const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
    pub const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;

    pub const CF_HDROP: u32 = 15;

    pub const CLSCTX_INPROC_SERVER: u32 = 0x1;
    pub const FOS_NOCHANGEDIR: u32 = 0x0000_0008;
    pub const FOS_PICKFOLDERS: u32 = 0x0000_0020;
    pub const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    pub const FOS_ALLOWMULTISELECT: u32 = 0x0000_0200;
    pub const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;
    pub const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    #[repr(C)]
    pub struct GUID {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub const CLSID_FILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xDC1C_5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };

    pub const IID_I_FILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xD57C_7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };

    pub const IID_I_SHELL_ITEM: GUID = GUID {
        data1: 0x4382_6D1E,
        data2: 0xE718,
        data3: 0x42EE,
        data4: [0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE],
    };

    #[repr(C)]
    pub struct OPENFILENAMEW {
        pub lStructSize: u32,
        pub hwndOwner: HWND,
        pub hInstance: HINSTANCE,
        pub lpstrFilter: *const u16,
        pub lpstrCustomFilter: *mut u16,
        pub nMaxCustFilter: u32,
        pub nFilterIndex: u32,
        pub lpstrFile: *mut u16,
        pub nMaxFile: u32,
        pub lpstrFileTitle: *mut u16,
        pub nMaxFileTitle: u32,
        pub lpstrInitialDir: *const u16,
        pub lpstrTitle: *const u16,
        pub Flags: u32,
        pub nFileOffset: u16,
        pub nFileExtension: u16,
        pub lpstrDefExt: *const u16,
        pub lCustData: isize,
        pub lpfnHook: *const c_void,
        pub lpTemplateName: *const u16,
        pub pvReserved: *mut c_void,
        pub dwReserved: u32,
        pub FlagsEx: u32,
    }

    #[repr(C)]
    pub struct BROWSEINFOW {
        pub hwndOwner: HWND,
        pub pidlRoot: *const c_void,
        pub pszDisplayName: *mut u16,
        pub lpszTitle: *const u16,
        pub ulFlags: u32,
        pub lpfn: *const c_void,
        pub lParam: isize,
        pub iImage: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LoadLibraryW(lpLibFileName: *const u16) -> HMODULE;
        pub fn GetProcAddress(hModule: HMODULE, lpProcName: *const u8) -> *const c_void;
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn OpenClipboard(hWndNewOwner: HWND) -> i32;
        pub fn CloseClipboard() -> i32;
        pub fn IsClipboardFormatAvailable(format: u32) -> i32;
        pub fn GetClipboardData(uFormat: u32) -> *mut c_void;
    }

    #[link(name = "comdlg32")]
    extern "system" {
        pub fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
        pub fn GetSaveFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        pub fn DragQueryFileW(
            hDrop: *mut c_void,
            iFile: u32,
            lpszFile: *mut u16,
            cch: u32,
        ) -> u32;
        pub fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
        pub fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> i32;
        pub fn ShellExecuteW(
            hwnd: HWND,
            lpOperation: *const u16,
            lpFile: *const u16,
            lpParameters: *const u16,
            lpDirectory: *const u16,
            nShowCmd: i32,
        ) -> *mut c_void;
    }

    #[link(name = "ole32")]
    extern "system" {
        pub fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> HRESULT;
        pub fn CoUninitialize();
        pub fn CoCreateInstance(
            rclsid: *const GUID,
            pUnkOuter: *mut c_void,
            dwClsContext: u32,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> HRESULT;
        pub fn CoTaskMemFree(pv: *mut c_void);
    }
}

use dlg_api::*;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn wide_ptr_to_string(ptr_w: *const u16) -> String {
    if ptr_w.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr_w.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr_w, len))
}

#[inline]
unsafe fn com_vtable(obj: *mut c_void) -> *const *const c_void {
    *(obj as *const *const *const c_void)
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
    let f: ReleaseFn = std::mem::transmute(*com_vtable(obj).add(2));
    let _ = f(obj);
}

unsafe fn create_shell_item_from_path(path: &Path) -> *mut c_void {
    if !path.exists() {
        return ptr::null_mut();
    }
    let dll = to_wide("shell32.dll");
    let module = LoadLibraryW(dll.as_ptr());
    if module.is_null() {
        return ptr::null_mut();
    }
    let proc = GetProcAddress(module, b"SHCreateItemFromParsingName\0".as_ptr());
    if proc.is_null() {
        return ptr::null_mut();
    }
    type CreateItemFn = unsafe extern "system" fn(
        *const u16,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT;
    let func: CreateItemFn = std::mem::transmute(proc);
    let path_w = to_wide(&path.to_string_lossy());
    let mut item: *mut c_void = ptr::null_mut();
    let hr = func(
        path_w.as_ptr(),
        ptr::null_mut(),
        &IID_I_SHELL_ITEM,
        &mut item,
    );
    if hr >= 0 {
        item
    } else {
        ptr::null_mut()
    }
}

unsafe fn pick_folder_legacy(owner: HWND, prompt: &str) -> Option<PathBuf> {
    let title = to_wide(prompt);
    let mut display = [0u16; 260];
    let mut bi: BROWSEINFOW = std::mem::zeroed();
    bi.hwndOwner = owner;
    bi.pszDisplayName = display.as_mut_ptr();
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    let pidl = SHBrowseForFolderW(&mut bi);
    if pidl.is_null() {
        return None;
    }
    let mut path_buf = [0u16; 4096];
    let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
    CoTaskMemFree(pidl);
    if ok == 0 {
        return None;
    }
    let len = path_buf.iter().position(|&c| c == 0).unwrap_or(path_buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&path_buf[..len])))
}

/// Modern Windows Explorer klasor secici (IFileOpenDialog + FOS_PICKFOLDERS).
/// Coklu klasor secimini destekler; COM basarisiz olursa legacy SHBrowseForFolderW yedegine duser.
pub unsafe fn pick_folders_modern(
    owner: HWND,
    title: &str,
    ok_label: &str,
    initial_dir: Option<&Path>,
    multi_select: bool,
) -> Vec<PathBuf> {
    let com_hr = CoInitializeEx(ptr::null_mut(), 0x2);
    let need_uninit = com_hr == 0 || com_hr == 1;

    let mut dlg: *mut c_void = ptr::null_mut();
    let hr = CoCreateInstance(
        &CLSID_FILE_OPEN_DIALOG,
        ptr::null_mut(),
        CLSCTX_INPROC_SERVER,
        &IID_I_FILE_OPEN_DIALOG,
        &mut dlg,
    );
    if hr < 0 || dlg.is_null() {
        let out = pick_folder_legacy(owner, title).into_iter().collect();
        if need_uninit {
            CoUninitialize();
        }
        return out;
    }

    let vt = com_vtable(dlg);
    type ShowFn = unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT;
    type SetOptsFn = unsafe extern "system" fn(*mut c_void, u32) -> HRESULT;
    type GetOptsFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT;
    type SetItemFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT;
    type SetTextFn = unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT;
    type GetResultsFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;

    let mut opts: u32 = 0;
    let get_opts: GetOptsFn = std::mem::transmute(*vt.add(10));
    let _ = get_opts(dlg, &mut opts);

    opts |= FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    if multi_select {
        opts |= FOS_ALLOWMULTISELECT;
    }
    let set_opts: SetOptsFn = std::mem::transmute(*vt.add(9));
    let _ = set_opts(dlg, opts);

    let title_w = to_wide(title);
    let set_title: SetTextFn = std::mem::transmute(*vt.add(17));
    let _ = set_title(dlg, title_w.as_ptr());

    let ok_w = to_wide(ok_label);
    let set_ok: SetTextFn = std::mem::transmute(*vt.add(18));
    let _ = set_ok(dlg, ok_w.as_ptr());

    if let Some(dir) = initial_dir {
        if dir.is_dir() {
            let folder_item = create_shell_item_from_path(dir);
            if !folder_item.is_null() {
                let set_folder: SetItemFn = std::mem::transmute(*vt.add(12));
                let _ = set_folder(dlg, folder_item);
                com_release(folder_item);
            }
        }
    }

    let show: ShowFn = std::mem::transmute(*vt.add(3));
    let show_hr = show(dlg, owner);
    let mut results = Vec::new();

    if show_hr == 0 {
        let mut arr: *mut c_void = ptr::null_mut();
        let get_results: GetResultsFn = std::mem::transmute(*vt.add(27));
        if get_results(dlg, &mut arr) >= 0 && !arr.is_null() {
            let arr_vt = com_vtable(arr);
            type GetCountFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT;
            type GetItemAtFn =
                unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT;

            let mut count: u32 = 0;
            let get_count: GetCountFn = std::mem::transmute(*arr_vt.add(7));
            if get_count(arr, &mut count) >= 0 {
                let get_item_at: GetItemAtFn = std::mem::transmute(*arr_vt.add(8));
                for idx in 0..count {
                    let mut item: *mut c_void = ptr::null_mut();
                    if get_item_at(arr, idx, &mut item) >= 0 && !item.is_null() {
                        let item_vt = com_vtable(item);
                        type GetDispFn = unsafe extern "system" fn(
                            *mut c_void,
                            u32,
                            *mut *mut u16,
                        ) -> HRESULT;
                        let get_disp: GetDispFn = std::mem::transmute(*item_vt.add(5));
                        let mut name_ptr: *mut u16 = ptr::null_mut();
                        if get_disp(item, SIGDN_FILESYSPATH, &mut name_ptr) >= 0
                            && !name_ptr.is_null()
                        {
                            let s = wide_ptr_to_string(name_ptr);
                            CoTaskMemFree(name_ptr as *mut c_void);
                            if !s.is_empty() {
                                results.push(PathBuf::from(s));
                            }
                        }
                        com_release(item);
                    }
                }
            }
            com_release(arr);
        }
    }

    com_release(dlg);
    if need_uninit {
        CoUninitialize();
    }
    results
}

pub unsafe fn pick_multiple_files(owner: HWND, initial_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut buf = vec![0u16; 65536];
    let filter: Vec<u16> = "Tüm Dosyalar (*.*)\0*.*\0\0".encode_utf16().collect();
    let title = to_wide("Paketlenecek Dosyaları Seç");
    let init_w = initial_dir
        .filter(|d| d.is_dir())
        .map(|d| to_wide(&d.to_string_lossy()));

    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) == 0 {
        return Vec::new();
    }

    let mut parts = Vec::new();
    let mut start = 0;
    while start < buf.len() {
        let mut end = start;
        while end < buf.len() && buf[end] != 0 {
            end += 1;
        }
        if end == start {
            break;
        }
        parts.push(String::from_utf16_lossy(&buf[start..end]));
        start = end + 1;
    }

    if parts.len() == 1 {
        vec![PathBuf::from(&parts[0])]
    } else if parts.len() > 1 {
        let dir = PathBuf::from(&parts[0]);
        parts[1..].iter().map(|f| dir.join(f)).collect()
    } else {
        Vec::new()
    }
}

pub unsafe fn pick_ugr_file(owner: HWND, initial_dir: Option<&Path>) -> Option<PathBuf> {
    let mut buf = vec![0u16; 4096];
    let filter: Vec<u16> = "UGR Arşivi (*.ugr)\0*.ugr\0Tüm Dosyalar (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Açılacak .ugr Arşivini Seç");
    let init_w = initial_dir
        .filter(|d| d.is_dir())
        .map(|d| to_wide(&d.to_string_lossy()));

    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub unsafe fn pick_save_ugr(
    owner: HWND,
    suggested_path: Option<&Path>,
    fallback_dir: Option<&Path>,
) -> Option<PathBuf> {
    let mut buf = vec![0u16; 4096];
    let def_name_str = suggested_path
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "arsiv.ugr".to_string());
    let def_name = to_wide(&def_name_str);
    let copy_len = def_name.len().min(buf.len());
    buf[..copy_len].copy_from_slice(&def_name[..copy_len]);

    let init_dir_path = suggested_path
        .and_then(|p| p.parent())
        .filter(|d| d.is_dir())
        .or_else(|| fallback_dir.filter(|d| d.is_dir()));
    let init_w = init_dir_path.map(|d| to_wide(&d.to_string_lossy()));

    let filter: Vec<u16> = "UGR Arşivi (*.ugr)\0*.ugr\0\0".encode_utf16().collect();
    let def_ext = to_wide("ugr");
    let title = to_wide("UGR Arşivini Kaydet");

    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetSaveFileNameW(&mut ofn) == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub unsafe fn has_clipboard_files() -> bool {
    IsClipboardFormatAvailable(CF_HDROP) != 0
}

pub unsafe fn read_clipboard_files(owner: HWND) -> Vec<PathBuf> {
    if IsClipboardFormatAvailable(CF_HDROP) == 0 {
        return Vec::new();
    }
    if OpenClipboard(owner) == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let hdrop = GetClipboardData(CF_HDROP);
    if !hdrop.is_null() {
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, ptr::null_mut(), 0);
        for i in 0..count {
            let len = DragQueryFileW(hdrop, i, ptr::null_mut(), 0);
            let mut buf = vec![0u16; (len + 1) as usize];
            DragQueryFileW(hdrop, i, buf.as_mut_ptr(), len + 1);
            let p = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            if p.exists() {
                out.push(p);
            }
        }
    }
    CloseClipboard();
    out
}

pub unsafe fn pick_archive_file(owner: HWND, initial_dir: Option<&Path>) -> Option<PathBuf> {
    let mut buf = vec![0u16; 4096];
    let filter: Vec<u16> = "Tüm Arşivler (*.ugr;*.zip;*.rar;*.7z;*.tar;*.gz;*.tgz;*.bz2;*.xz;*.zst;*.cab;*.jar)\0*.ugr;*.zip;*.rar;*.7z;*.tar;*.gz;*.tgz;*.bz2;*.xz;*.zst;*.cab;*.jar\0UGR Arşivi (*.ugr)\0*.ugr\0Tüm Dosyalar (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Açılacak Arşiv Dosyasını Seç");
    let init_w = initial_dir
        .filter(|d| d.is_dir())
        .map(|d| to_wide(&d.to_string_lossy()));

    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub unsafe fn pick_save_archive(
    owner: HWND,
    suggested_path: Option<&Path>,
    fallback_dir: Option<&Path>,
    default_ext: &str,
) -> Option<PathBuf> {
    let mut buf = vec![0u16; 4096];
    let def_name_str = suggested_path
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("arsiv.{}", default_ext.trim_start_matches('.')));
    let def_name = to_wide(&def_name_str);
    let copy_len = def_name.len().min(buf.len());
    buf[..copy_len].copy_from_slice(&def_name[..copy_len]);

    let init_dir_path = suggested_path
        .and_then(|p| p.parent())
        .filter(|d| d.is_dir())
        .or_else(|| fallback_dir.filter(|d| d.is_dir()));
    let init_w = init_dir_path.map(|d| to_wide(&d.to_string_lossy()));

    let filter: Vec<u16> = "UGR Arşivi (*.ugr)\0*.ugr\0ZIP Arşivi (*.zip)\0*.zip\07-Zip Arşivi (*.7z)\0*.7z\0TAR+Zstd (*.tar.zst)\0*.tar.zst\0TAR+GZip (*.tar.gz)\0*.tar.gz\0TAR+XZ (*.tar.xz)\0*.tar.xz\0TAR+BZip2 (*.tar.bz2)\0*.tar.bz2\0TAR (*.tar)\0*.tar\0Tüm Dosyalar (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext = to_wide(default_ext.trim_start_matches('.'));
    let title = to_wide("Arşiv Dosyasını Kaydet");

    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetSaveFileNameW(&mut ofn) == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub fn open_with_default_app(path: &Path) {
    let op = to_wide("open");
    let file_w = to_wide(&path.to_string_lossy());
    unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            op.as_ptr(),
            file_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            1, // SW_SHOWNORMAL
        );
    }
}

pub fn reveal_in_explorer(path: &Path) {
    if path.is_file() {
        let arg = format!("/select,{}", path.display());
        let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
    } else if path.is_dir() {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    } else if let Some(parent) = path.parent() {
        if parent.is_dir() {
            let _ = std::process::Command::new("explorer.exe").arg(parent).spawn();
        }
    }
}
