#![allow(dead_code)]

use crate::compress::{self, BlockHint, CompressionLevel};
use crate::crypto::{self, ArchiveKeys};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

// ============================================================================
// 1. FORMAT SABITLERI VE VERI YAPILARI (SAF UGR v5)
// ============================================================================

const MAGIC: &[u8; 4] = b"UGR!";
const FOOTER_MAGIC: &[u8; 4] = b"UGR5";
const VERSION: u8 = 5;
const FLAG_CUSTOM_PASS: u8 = 0x01;

const HEADER_LEN: usize = 34; // 4 magic + 1 ver + 1 flags + 16 salt + 12 base_nonce
const TAG_LEN: usize = 32;    // BLAKE3-keyed AEAD etiketi
const FOOTER_LEN: usize = 52; // 8 dir_off + 4 dir_comp + 4 dir_orig + 32 dir_tag + 4 "UGR5"
const MIN_ARCHIVE_LEN: u64 = (HEADER_LEN + FOOTER_LEN) as u64;

const V5_LAYOUT_DIRECT: u8 = 0x00;
const V5_LAYOUT_DEDUP: u8 = 0x01;

const MAX_ALLOWED_SUPERBLOCK: usize = 16 * 1024 * 1024;
const MAX_ALLOWED_DIR_BLOB: usize = 128 * 1024 * 1024;
const DIR_FRAME_ID: u64 = u64::MAX;

// FastCDC parametreleri (8 KB .. 128 KB degisken icerik bloklari)
const CDC_MIN: usize = 8 * 1024;
const CDC_AVG: usize = 32 * 1024;
const CDC_MAX: usize = 128 * 1024;
const CDC_MASK_S: u64 = 0x0000_D903_0353_0000;
const CDC_MASK_L: u64 = 0x0000_D900_0353_0000;
const DEDUP_MIN_TOTAL_BYTES: u64 = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressStage {
    Scanning,
    Packing,
    Verifying,
    Unpacking,
}

#[derive(Clone, Debug)]
pub struct ArchiveProgress {
    pub stage: ProgressStage,
    pub percent: f32,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub current_item: String,
}

#[derive(Clone, Debug)]
pub struct ArchiveHeaderInfo {
    pub version: u8,
    pub needs_password: bool,
    pub archive_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub is_dir: bool,
    pub orig_size: u64,
    pub comp_size: u64,
}

#[derive(Clone, Debug)]
pub struct PackStats {
    pub file_count: u32,
    pub dir_count: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct UnpackStats {
    pub file_count: u32,
    pub dir_count: u32,
    pub extracted_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct VerifyStats {
    pub file_count: u32,
    pub dir_count: u32,
    pub verified_bytes: u64,
    pub block_count: u32,
}

struct ParsedHeader {
    version: u8,
    flags: u8,
    salt: [u8; 16],
    nonce: [u8; 12],
    raw: [u8; HEADER_LEN],
}

struct ParsedFooter {
    dir_offset: u64,
    dir_comp_len: u32,
    dir_orig_len: u32,
    dir_tag: [u8; TAG_LEN],
}

#[derive(Clone, Copy)]
struct BlockIndexEntry {
    offset: u64,
    orig_len: u32,
    comp_len: u32,
}

struct DirFileRecord {
    path: String,
    orig_size: u64,
    comp_size: u64,
}

struct ArchiveDirectory {
    layout: u8,
    dirs: Vec<String>,
    files: Vec<DirFileRecord>,
    total_bytes: u64,
    blocks: Vec<BlockIndexEntry>,
    unique_lens: Vec<u32>,
    recipes: Vec<Vec<u32>>,
}

enum CollectedEntry {
    File {
        disk_path: PathBuf,
        archive_path: String,
        size: u64,
    },
    Dir {
        archive_path: String,
    },
}

struct FileEntryMeta {
    disk_path: PathBuf,
    archive_path: String,
    size: u64,
    hint: BlockHint,
}

struct UniqueChunkSource {
    file_idx: usize,
    offset: u64,
    len: u32,
    hint: BlockHint,
}

// ============================================================================
// 2. YARDIMCI SERILESTIRME VE COZUMLEME ARACLARI
// ============================================================================

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact_slice(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Dizin boyutu tasmasi")
        })?;
        if end > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Arsiv dizini beklenmedik sekilde sonlandi",
            ));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.read_exact_slice(1)?[0])
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        let b = self.read_exact_slice(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        let b = self.read_exact_slice(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        let b = self.read_exact_slice(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str_u16(&mut self) -> io::Result<String> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_exact_slice(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Gecersiz UTF-8 dosya yolu"))
    }
}

fn push_str_u16(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let b = s.as_bytes();
    let len = u16::try_from(b.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Dosya yolu cok uzun"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

#[inline]
fn build_block_aad(header_raw: &[u8; HEADER_LEN], orig_len: u32) -> [u8; HEADER_LEN + 4] {
    let mut aad = [0u8; HEADER_LEN + 4];
    aad[..HEADER_LEN].copy_from_slice(header_raw);
    aad[HEADER_LEN..].copy_from_slice(&orig_len.to_le_bytes());
    aad
}

#[inline]
fn build_dir_aad(
    header_raw: &[u8; HEADER_LEN],
    dir_offset: u64,
    dir_orig_len: u32,
    dir_comp_len: u32,
) -> [u8; HEADER_LEN + 16] {
    let mut aad = [0u8; HEADER_LEN + 16];
    aad[..HEADER_LEN].copy_from_slice(header_raw);
    aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&dir_offset.to_le_bytes());
    aad[HEADER_LEN + 8..HEADER_LEN + 12].copy_from_slice(&dir_orig_len.to_le_bytes());
    aad[HEADER_LEN + 12..HEADER_LEN + 16].copy_from_slice(&dir_comp_len.to_le_bytes());
    aad
}

fn worker_count() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 16)
}

fn superblock_target(level: CompressionLevel) -> usize {
    match level {
        CompressionLevel::Store => 1024 * 1024,      // 1 MiB
        CompressionLevel::Fast => 4 * 1024 * 1024,   // 4 MiB (Zstd 1.6 lvl 3)
        CompressionLevel::Normal => 4 * 1024 * 1024, // 4 MiB (Zstd 1.6 lvl 9)
        CompressionLevel::Max => 8 * 1024 * 1024,    // 8 MiB (PPMd8 / LZMA2-BCJ 8 MiB)
    }
}

fn hint_for_path(path: &str) -> BlockHint {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "ifc" | "json" | "xml" | "html" | "htm" | "css" | "js" | "mjs" | "ts" | "tsx"
        | "jsx" | "txt" | "csv" | "tsv" | "log" | "md" | "rs" | "py" | "c" | "cpp"
        | "h" | "hpp" | "dxf" | "svg" | "sql" | "yaml" | "yml" | "toml" | "ini" | "cfg"
        | "conf" | "bat" | "ps1" | "sh" | "lsp" | "scr" | "cuix" | "mnl" => BlockHint::Text,
        "exe" | "dll" | "arx" | "dbx" | "ocx" | "sys" | "so" | "dylib" | "pyd" | "node" => {
            BlockHint::Executable
        }
        "jpg" | "jpeg" | "mp4" | "m4a" | "m4v" | "mov" | "mkv" | "avi" | "mp3" | "aac" | "ogg"
        | "opus" | "heic" | "heif" | "webp" | "zip" | "rar" | "7z" | "gz" | "bz2" | "xz"
        | "zst" => BlockHint::AlreadyCompressed,
        _ => BlockHint::General,
    }
}

// ============================================================================
// 3. PARALEL FASTCDC + BLAKE3 TEKILLESTIRME MOTORU
// ============================================================================

fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for entry in &mut table {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *entry = state ^ (state.rotate_left(29));
    }
    table
}

fn find_cdc_boundary(data: &[u8], gear: &[u64; 256]) -> usize {
    if data.len() <= CDC_MIN {
        return data.len();
    }
    let max_len = data.len().min(CDC_MAX);
    let mid_len = max_len.min(CDC_AVG);
    let mut fp: u64 = 0;

    for i in CDC_MIN..mid_len {
        fp = (fp << 1).wrapping_add(gear[data[i] as usize]);
        if (fp & CDC_MASK_S) == 0 {
            return i + 1;
        }
    }
    for i in mid_len..max_len {
        fp = (fp << 1).wrapping_add(gear[data[i] as usize]);
        if (fp & CDC_MASK_L) == 0 {
            return i + 1;
        }
    }
    max_len
}

struct DedupJob {
    seq: usize,
    file_idx: usize,
    offset: u64,
    hint: BlockHint,
    data: Vec<u8>,
}

struct DedupDone {
    seq: usize,
    file_idx: usize,
    offset: u64,
    len: u32,
    hint: BlockHint,
    digest: [u8; 32],
}

fn build_dedup_index<F>(
    files: &[FileEntryMeta],
    total_bytes: u64,
    on_progress: &mut F,
) -> io::Result<(Vec<UniqueChunkSource>, Vec<Vec<u32>>)>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let n_workers = worker_count();
    let cancelled = Arc::new(AtomicBool::new(false));
    let (job_tx, job_rx) = mpsc::sync_channel::<DedupJob>(n_workers * 4);
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::sync_channel::<DedupDone>(n_workers * 4);

    let file_meta_for_prod: Vec<(PathBuf, u64, BlockHint)> = files
        .iter()
        .map(|f| (f.disk_path.clone(), f.size, f.hint))
        .collect();

    let mut hash_to_id: HashMap<[u8; 32], u32> = HashMap::new();
    let mut unique_sources: Vec<UniqueChunkSource> = Vec::new();
    let mut recipes: Vec<Vec<u32>> = vec![Vec::new(); files.len()];

    let mut prod_err: Option<io::Error> = None;
    let mut cons_err: Option<io::Error> = None;

    thread::scope(|s| {
        let mut workers = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let rx = Arc::clone(&job_rx);
            let tx = done_tx.clone();
            let cancel_flag = Arc::clone(&cancelled);
            workers.push(s.spawn(move || loop {
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let item = {
                    let g = rx.lock().unwrap();
                    g.recv()
                };
                match item {
                    Ok(j) => {
                        if cancel_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let len = j.data.len() as u32;
                        let digest = *blake3::hash(&j.data).as_bytes();
                        if tx
                            .send(DedupDone {
                                seq: j.seq,
                                file_idx: j.file_idx,
                                offset: j.offset,
                                len,
                                hint: j.hint,
                                digest,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }));
        }
        drop(job_rx);
        drop(done_tx);

        let cancel_prod = Arc::clone(&cancelled);
        let prod_handle = s.spawn(move || -> io::Result<()> {
            let gear = build_gear_table();
            let mut window = Vec::with_capacity(512 * 1024);
            let mut read_tmp = vec![0u8; 256 * 1024];
            let mut seq = 0usize;

            for (file_idx, (disk_path, size, hint)) in file_meta_for_prod.iter().enumerate() {
                if cancel_prod.load(Ordering::Relaxed) {
                    break;
                }
                if *size == 0 {
                    continue;
                }
                let mut f = File::open(disk_path)?;
                window.clear();
                let mut file_offset: u64 = 0;
                let mut eof = false;

                loop {
                    if cancel_prod.load(Ordering::Relaxed) {
                        break;
                    }
                    while !eof && window.len() < CDC_MAX * 2 {
                        let n = f.read(&mut read_tmp)?;
                        if n == 0 {
                            eof = true;
                        } else {
                            window.extend_from_slice(&read_tmp[..n]);
                        }
                    }
                    if window.is_empty() {
                        break;
                    }

                    let cut = if !eof && window.len() >= CDC_MAX {
                        find_cdc_boundary(&window, &gear)
                    } else if eof {
                        find_cdc_boundary(&window, &gear)
                    } else {
                        continue;
                    };

                    let chunk_data = window.drain(..cut).collect::<Vec<u8>>();
                    if job_tx
                        .send(DedupJob {
                            seq,
                            file_idx,
                            offset: file_offset,
                            hint: *hint,
                            data: chunk_data,
                        })
                        .is_err()
                    {
                        return Ok(());
                    }
                    file_offset += cut as u64;
                    seq += 1;
                }
            }
            drop(job_tx);
            Ok(())
        });

        let mut next_seq = 0usize;
        let mut pending: BTreeMap<usize, DedupDone> = BTreeMap::new();
        let mut scanned_bytes: u64 = 0;
        let mut last_pct: f32 = -1.0;

        for done in &done_rx {
            pending.insert(done.seq, done);
            while let Some(item) = pending.remove(&next_seq) {
                next_seq += 1;
                scanned_bytes += item.len as u64;

                let cid = if let Some(&existing) = hash_to_id.get(&item.digest) {
                    existing
                } else {
                    let new_id = unique_sources.len() as u32;
                    hash_to_id.insert(item.digest, new_id);
                    unique_sources.push(UniqueChunkSource {
                        file_idx: item.file_idx,
                        offset: item.offset,
                        len: item.len,
                        hint: item.hint,
                    });
                    new_id
                };
                recipes[item.file_idx].push(cid);

                let pct = if total_bytes > 0 {
                    ((scanned_bytes as f32 / total_bytes as f32) * 15.0).min(15.0)
                } else {
                    15.0
                };
                if pct - last_pct >= 0.4 || scanned_bytes == total_bytes {
                    last_pct = pct;
                    if !on_progress(ArchiveProgress {
                        stage: ProgressStage::Packing,
                        percent: pct,
                        processed_bytes: 0,
                        total_bytes,
                        current_item: format!(
                            "FastCDC+BLAKE3 tekillestirme ({}/{})",
                            unique_sources.len(),
                            files[item.file_idx].archive_path
                        ),
                    }) {
                        cancelled.store(true, Ordering::Relaxed);
                        cons_err = Some(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "Islem kullanici tarafindan iptal edildi.",
                        ));
                        break;
                    }
                }
            }
            if cons_err.is_some() {
                break;
            }
        }
        drop(done_rx);

        if let Err(e) = prod_handle.join().unwrap() {
            prod_err = Some(e);
        }
        for w in workers {
            let _ = w.join();
        }
    });

    if let Some(e) = cons_err {
        return Err(e);
    }
    if let Some(e) = prod_err {
        return Err(e);
    }

    Ok((unique_sources, recipes))
}

// ============================================================================
// 4. PARALEL SUPER-BLOK SIKISTIRMA + AEAD MUHURLEME (CHACHA20 + BLAKE3-MAC)
// ============================================================================

struct CompJob {
    seq: usize,
    data: Vec<u8>,
    hint: BlockHint,
    label: String,
    contribs: Vec<(usize, u32)>,
}

struct CompDone {
    seq: usize,
    orig_len: usize,
    sealed_comp: Vec<u8>,
    tag: [u8; TAG_LEN],
    label: String,
    contribs: Vec<(usize, u32)>,
}

#[inline]
fn add_contrib(contribs: &mut Vec<(usize, u32)>, file_idx: usize, bytes: u32) {
    if bytes == 0 {
        return;
    }
    if let Some(last) = contribs.last_mut() {
        if last.0 == file_idx {
            last.1 = last.1.saturating_add(bytes);
            return;
        }
    }
    contribs.push((file_idx, bytes));
}

fn distribute_comp_sizes(
    file_comp_sizes: &mut [u64],
    contribs: &[(usize, u32)],
    comp_bytes: u64,
) {
    let total_raw: u64 = contribs.iter().map(|&(_, b)| b as u64).sum();
    if total_raw == 0 || contribs.is_empty() {
        return;
    }
    let mut assigned: u64 = 0;
    let mut largest_idx = contribs[0].0;
    let mut largest_bytes = 0u32;

    for &(file_idx, bytes) in contribs {
        if bytes >= largest_bytes {
            largest_bytes = bytes;
            largest_idx = file_idx;
        }
        let share = ((comp_bytes as u128 * bytes as u128) / (total_raw as u128)) as u64;
        file_comp_sizes[file_idx] = file_comp_sizes[file_idx].saturating_add(share);
        assigned += share;
    }
    if comp_bytes > assigned {
        file_comp_sizes[largest_idx] = file_comp_sizes[largest_idx].saturating_add(comp_bytes - assigned);
    }
}

fn write_parallel_superblocks<W, F, P>(
    writer: &mut BufWriter<W>,
    header_raw: &[u8; HEADER_LEN],
    keys: &ArchiveKeys,
    base_nonce: &[u8; 12],
    level: CompressionLevel,
    total_progress_bytes: u64,
    progress_base_pct: f32,
    file_comp_sizes: &mut [u64],
    on_progress: &mut F,
    produce: P,
) -> io::Result<(Vec<BlockIndexEntry>, u64)>
where
    W: Write,
    F: FnMut(ArchiveProgress) -> bool,
    P: FnOnce(&mpsc::SyncSender<CompJob>, &AtomicBool) -> io::Result<()> + Send,
{
    let n_workers = worker_count();
    let cancelled = Arc::new(AtomicBool::new(false));
    let (job_tx, job_rx) = mpsc::sync_channel::<CompJob>(n_workers * 2);
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::sync_channel::<CompDone>(n_workers * 2);

    let mut write_err: Option<io::Error> = None;
    let mut prod_err: Option<io::Error> = None;
    let mut block_index = Vec::new();
    let mut cursor_offset = HEADER_LEN as u64;

    thread::scope(|s| {
        let mut workers = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let rx = Arc::clone(&job_rx);
            let tx = done_tx.clone();
            let cancel_flag = Arc::clone(&cancelled);
            let enc_key = keys.enc_key;
            let mac_key = keys.mac_key;
            let nonce = *base_nonce;
            let hdr = *header_raw;

            workers.push(s.spawn(move || loop {
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let job = {
                    let guard = rx.lock().unwrap();
                    guard.recv()
                };
                match job {
                    Ok(j) => {
                        if cancel_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let orig_len = j.data.len();
                        let mut comp = compress::compress_block_with_hint(&j.data, level, j.hint);
                        let aad = build_block_aad(&hdr, orig_len as u32);
                        let tag = crypto::seal_frame_in_place(
                            &enc_key,
                            &mac_key,
                            &nonce,
                            j.seq as u64,
                            &aad,
                            &mut comp,
                        );
                        if tx
                            .send(CompDone {
                                seq: j.seq,
                                orig_len,
                                sealed_comp: comp,
                                tag,
                                label: j.label,
                                contribs: j.contribs,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }));
        }
        drop(done_tx);

        let cancel_prod = Arc::clone(&cancelled);
        let prod_handle = s.spawn(move || {
            let res = produce(&job_tx, &cancel_prod);
            drop(job_tx);
            res
        });

        let mut next_seq = 0usize;
        let mut pending: BTreeMap<usize, CompDone> = BTreeMap::new();
        let mut processed: u64 = 0;

        for item in &done_rx {
            pending.insert(item.seq, item);
            while let Some(ready) = pending.remove(&next_seq) {
                let comp_len = ready.sealed_comp.len() as u32;
                if let Err(e) = (|| -> io::Result<()> {
                    writer.write_all(&ready.sealed_comp)?;
                    writer.write_all(&ready.tag)?;
                    Ok(())
                })() {
                    cancelled.store(true, Ordering::Relaxed);
                    write_err = Some(e);
                    break;
                }

                block_index.push(BlockIndexEntry {
                    offset: cursor_offset,
                    orig_len: ready.orig_len as u32,
                    comp_len,
                });
                cursor_offset += comp_len as u64 + TAG_LEN as u64;
                distribute_comp_sizes(file_comp_sizes, &ready.contribs, comp_len as u64);

                processed += ready.orig_len as u64;
                next_seq += 1;

                let frac = if total_progress_bytes > 0 {
                    (processed as f32 / total_progress_bytes as f32).min(1.0)
                } else {
                    1.0
                };
                let pct = progress_base_pct + frac * (100.0 - progress_base_pct);
                if !on_progress(ArchiveProgress {
                    stage: ProgressStage::Packing,
                    percent: pct.min(100.0),
                    processed_bytes: processed,
                    total_bytes: total_progress_bytes,
                    current_item: ready.label,
                }) {
                    cancelled.store(true, Ordering::Relaxed);
                    write_err = Some(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Islem kullanici tarafindan iptal edildi.",
                    ));
                    break;
                }
            }
            if write_err.is_some() {
                break;
            }
        }

        if let Err(e) = prod_handle.join().unwrap() {
            prod_err = Some(e);
        }
        drop(job_rx);
        drop(done_rx);
        for w in workers {
            let _ = w.join();
        }
    });

    if let Some(e) = write_err {
        return Err(e);
    }
    if let Some(e) = prod_err {
        return Err(e);
    }

    Ok((block_index, cursor_offset))
}

// ============================================================================
// 5. ARSIV OLUSTURMA (pack_archive)
// ============================================================================

/// Dosya ve klasorleri paralel UGR v5 formatinda (Argon2id + FastCDC BLAKE3 + Zstd/PPMd8/LZMA2 + ChaCha20) paketler.
pub fn pack_archive<F>(
    output_path: &Path,
    inputs: &[PathBuf],
    password: Option<&str>,
    level: CompressionLevel,
    mut on_progress: F,
) -> io::Result<PackStats>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    if inputs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Paketlenecek en az bir dosya veya klasor secmelisin.",
        ));
    }

    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Scanning,
        percent: 0.0,
        processed_bytes: 0,
        total_bytes: 0,
        current_item: "Dosyalar taraniyor...".to_string(),
    });

    let skip_output = normalize_target_path(output_path);
    let mut entries = Vec::new();
    let mut seen_names = HashSet::new();

    for inp in inputs {
        if !inp.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Dosya veya klasor bulunamadi: {}", inp.display()),
            ));
        }
        collect_entries(inp, inp, skip_output.as_deref(), &mut seen_names, &mut entries)?;
    }

    if entries.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Secilen konumlarda paketlenecek dosya bulunamadi.",
        ));
    }

    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<FileEntryMeta> = Vec::new();
    let mut total_bytes: u64 = 0;

    for e in entries {
        match e {
            CollectedEntry::Dir { archive_path } => dirs.push(archive_path),
            CollectedEntry::File {
                disk_path,
                archive_path,
                size,
            } => {
                total_bytes = total_bytes.saturating_add(size);
                let hint = hint_for_path(&archive_path);
                files.push(FileEntryMeta {
                    disk_path,
                    archive_path,
                    size,
                    hint,
                });
            }
        }
    }

    // Mini-solid etkisi: ayni uzantili dosyalari (DWG+BAK, DLL, IFC, PNG) yan yana grupla
    files.sort_by(|a, b| {
        let ea = Path::new(&a.archive_path)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let eb = Path::new(&b.archive_path)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        ea.cmp(&eb).then_with(|| a.archive_path.cmp(&b.archive_path))
    });

    let dir_count = u32::try_from(dirs.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Cok fazla klasor"))?;
    let file_count = u32::try_from(files.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Cok fazla dosya"))?;

    let use_dedup =
        files.len() >= 2 && total_bytes >= DEDUP_MIN_TOTAL_BYTES && level != CompressionLevel::Store;

    let dedup_data = if use_dedup {
        Some(build_dedup_index(&files, total_bytes, &mut on_progress)?)
    } else {
        None
    };

    let salt: [u8; 16] = crypto::random_array();
    let base_nonce: [u8; 12] = crypto::random_array();
    let (flags, pass_bytes) = match password {
        Some(p) if !p.is_empty() => (FLAG_CUSTOM_PASS, Some(p.as_bytes())),
        _ => (0u8, None),
    };
    let keys = crypto::derive_archive_keys(pass_bytes, &salt)?;

    let mut header_raw = [0u8; HEADER_LEN];
    header_raw[0..4].copy_from_slice(MAGIC);
    header_raw[4] = VERSION;
    header_raw[5] = flags;
    header_raw[6..22].copy_from_slice(&salt);
    header_raw[22..34].copy_from_slice(&base_nonce);

    let sb_target = superblock_target(level);
    let mut file_comp_sizes = vec![0u64; files.len()];

    let result = (|| -> io::Result<u64> {
        let out_file = File::create(output_path)?;
        let mut writer = BufWriter::with_capacity(512 * 1024, out_file);
        writer.write_all(&header_raw)?;

        let (layout, block_index, dir_offset, unique_lens, recipes) =
            if let Some((unique_sources, recipes)) = dedup_data {
                let unique_total_bytes: u64 = unique_sources.iter().map(|u| u.len as u64).sum();
                let unique_lens: Vec<u32> = unique_sources.iter().map(|u| u.len).collect();
                let file_paths: Vec<(PathBuf, String)> = files
                    .iter()
                    .map(|f| (f.disk_path.clone(), f.archive_path.clone()))
                    .collect();

                let (block_index, dir_offset) = write_parallel_superblocks(
                    &mut writer,
                    &header_raw,
                    &keys,
                    &base_nonce,
                    level,
                    unique_total_bytes,
                    15.0,
                    &mut file_comp_sizes,
                    &mut on_progress,
                    move |tx, cancel| {
                        let mut seq = 0usize;
                        let mut cur_buf = Vec::with_capacity(sb_target);
                        let mut cur_contribs: Vec<(usize, u32)> = Vec::new();
                        let mut cur_hint = BlockHint::General;
                        let mut cur_label = String::new();
                        let mut open_file: Option<(usize, File, u64)> = None;

                        for src in &unique_sources {
                            if cancel.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            if !cur_buf.is_empty()
                                && (cur_buf.len() + src.len as usize > sb_target
                                    || cur_hint != src.hint)
                            {
                                let send_buf =
                                    std::mem::replace(&mut cur_buf, Vec::with_capacity(sb_target));
                                let send_contribs = std::mem::take(&mut cur_contribs);
                                if tx
                                    .send(CompJob {
                                        seq,
                                        data: send_buf,
                                        hint: cur_hint,
                                        label: std::mem::take(&mut cur_label),
                                        contribs: send_contribs,
                                    })
                                    .is_err()
                                {
                                    return Ok(());
                                }
                                seq += 1;
                            }
                            if cur_buf.is_empty() {
                                cur_hint = src.hint;
                            }
                            cur_label = file_paths[src.file_idx].1.clone();
                            add_contrib(&mut cur_contribs, src.file_idx, src.len);

                            let need_open = match &open_file {
                                Some((idx, _, _)) => *idx != src.file_idx,
                                None => true,
                            };
                            if need_open {
                                let f = File::open(&file_paths[src.file_idx].0)?;
                                open_file = Some((src.file_idx, f, 0));
                            }
                            let (_, f, cur_pos) = open_file.as_mut().unwrap();
                            if *cur_pos != src.offset {
                                f.seek(SeekFrom::Start(src.offset))?;
                                *cur_pos = src.offset;
                            }
                            let start = cur_buf.len();
                            cur_buf.resize(start + src.len as usize, 0);
                            f.read_exact(&mut cur_buf[start..])?;
                            *cur_pos += src.len as u64;
                        }

                        if !cur_buf.is_empty() && !cancel.load(Ordering::Relaxed) {
                            let _ = tx.send(CompJob {
                                seq,
                                data: cur_buf,
                                hint: cur_hint,
                                label: cur_label,
                                contribs: cur_contribs,
                            });
                        }
                        Ok(())
                    },
                )?;
                (
                    V5_LAYOUT_DEDUP,
                    block_index,
                    dir_offset,
                    unique_lens,
                    recipes,
                )
            } else {
                let direct_files: Vec<(PathBuf, String, u64, BlockHint)> = files
                    .iter()
                    .map(|f| (f.disk_path.clone(), f.archive_path.clone(), f.size, f.hint))
                    .collect();

                let (block_index, dir_offset) = write_parallel_superblocks(
                    &mut writer,
                    &header_raw,
                    &keys,
                    &base_nonce,
                    level,
                    total_bytes,
                    0.0,
                    &mut file_comp_sizes,
                    &mut on_progress,
                    move |tx, cancel| {
                        let mut seq = 0usize;
                        let mut cur_buf = Vec::with_capacity(sb_target);
                        let mut cur_contribs: Vec<(usize, u32)> = Vec::new();
                        let mut cur_hint = BlockHint::General;
                        let mut cur_label = String::new();
                        let mut rbuf = vec![0u8; 256 * 1024];

                        for (file_idx, (disk_path, arc_path, size, fhint)) in
                            direct_files.iter().enumerate()
                        {
                            if cancel.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            if *size == 0 {
                                continue;
                            }
                            if !cur_buf.is_empty() && cur_hint != *fhint {
                                let send_buf =
                                    std::mem::replace(&mut cur_buf, Vec::with_capacity(sb_target));
                                let send_contribs = std::mem::take(&mut cur_contribs);
                                if tx
                                    .send(CompJob {
                                        seq,
                                        data: send_buf,
                                        hint: cur_hint,
                                        label: std::mem::take(&mut cur_label),
                                        contribs: send_contribs,
                                    })
                                    .is_err()
                                {
                                    return Ok(());
                                }
                                seq += 1;
                            }
                            if cur_buf.is_empty() {
                                cur_hint = *fhint;
                            }
                            cur_label = arc_path.clone();

                            let mut f = File::open(disk_path)?;
                            let mut left = *size;
                            while left > 0 {
                                if cancel.load(Ordering::Relaxed) {
                                    return Ok(());
                                }
                                let want = (left as usize)
                                    .min(rbuf.len())
                                    .min(sb_target - cur_buf.len());
                                f.read_exact(&mut rbuf[..want])?;
                                cur_buf.extend_from_slice(&rbuf[..want]);
                                add_contrib(&mut cur_contribs, file_idx, want as u32);
                                left -= want as u64;

                                if cur_buf.len() == sb_target {
                                    let send_buf = std::mem::replace(
                                        &mut cur_buf,
                                        Vec::with_capacity(sb_target),
                                    );
                                    let send_contribs = std::mem::take(&mut cur_contribs);
                                    if tx
                                        .send(CompJob {
                                            seq,
                                            data: send_buf,
                                            hint: cur_hint,
                                            label: cur_label.clone(),
                                            contribs: send_contribs,
                                        })
                                        .is_err()
                                    {
                                        return Ok(());
                                    }
                                    seq += 1;
                                }
                            }
                        }

                        if !cur_buf.is_empty() && !cancel.load(Ordering::Relaxed) {
                            let _ = tx.send(CompJob {
                                seq,
                                data: cur_buf,
                                hint: cur_hint,
                                label: cur_label,
                                contribs: cur_contribs,
                            });
                        }
                        Ok(())
                    },
                )?;
                (
                    V5_LAYOUT_DIRECT,
                    block_index,
                    dir_offset,
                    Vec::new(),
                    Vec::new(),
                )
            };

        if total_bytes == 0 {
            let _ = on_progress(ArchiveProgress {
                stage: ProgressStage::Packing,
                percent: 100.0,
                processed_bytes: 0,
                total_bytes: 0,
                current_item: "Tamamlandi".to_string(),
            });
        }

        // Merkezi Dizin Cercevesini olustur, sikistir ve u64::MAX frame ile AEAD muhurle
        let mut dir_plain = Vec::with_capacity(1024 + files.len() * 64);
        dir_plain.push(layout);
        dir_plain.extend_from_slice(&dir_count.to_le_bytes());
        for d in &dirs {
            push_str_u16(&mut dir_plain, d)?;
        }
        dir_plain.extend_from_slice(&file_count.to_le_bytes());
        for (idx, f) in files.iter().enumerate() {
            push_str_u16(&mut dir_plain, &f.archive_path)?;
            dir_plain.extend_from_slice(&f.size.to_le_bytes());
            dir_plain.extend_from_slice(&file_comp_sizes[idx].to_le_bytes());
        }
        dir_plain.extend_from_slice(&total_bytes.to_le_bytes());

        let block_count = u32::try_from(block_index.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Cok fazla super-blok"))?;
        dir_plain.extend_from_slice(&block_count.to_le_bytes());
        for b in &block_index {
            dir_plain.extend_from_slice(&b.offset.to_le_bytes());
            dir_plain.extend_from_slice(&b.orig_len.to_le_bytes());
            dir_plain.extend_from_slice(&b.comp_len.to_le_bytes());
        }

        if layout == V5_LAYOUT_DEDUP {
            let unique_count = u32::try_from(unique_lens.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Cok fazla tekil parca")
            })?;
            dir_plain.extend_from_slice(&unique_count.to_le_bytes());
            for &ul in &unique_lens {
                dir_plain.extend_from_slice(&ul.to_le_bytes());
            }
            for rec in &recipes {
                let rlen = rec.len() as u32;
                dir_plain.extend_from_slice(&rlen.to_le_bytes());
                for &cid in rec {
                    dir_plain.extend_from_slice(&cid.to_le_bytes());
                }
            }
        }

        let dir_orig_len = u32::try_from(dir_plain.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Dizin tablosu cok buyuk"))?;
        let mut dir_blob =
            compress::compress_block_with_hint(&dir_plain, CompressionLevel::Fast, BlockHint::General);
        let dir_comp_len = u32::try_from(dir_blob.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Sikismis dizin cok buyuk"))?;
        let dir_aad = build_dir_aad(&header_raw, dir_offset, dir_orig_len, dir_comp_len);
        let dir_tag = crypto::seal_frame_in_place(
            &keys.enc_key,
            &keys.mac_key,
            &base_nonce,
            DIR_FRAME_ID,
            &dir_aad,
            &mut dir_blob,
        );

        writer.write_all(&dir_blob)?;
        writer.write_all(&dir_offset.to_le_bytes())?;
        writer.write_all(&dir_comp_len.to_le_bytes())?;
        writer.write_all(&dir_orig_len.to_le_bytes())?;
        writer.write_all(&dir_tag)?;
        writer.write_all(FOOTER_MAGIC)?;
        writer.flush()?;

        Ok(dir_offset + dir_comp_len as u64 + FOOTER_LEN as u64)
    })();

    match result {
        Ok(archive_bytes) => Ok(PackStats {
            file_count,
            dir_count,
            original_bytes: total_bytes,
            archive_bytes,
        }),
        Err(e) => {
            let _ = fs::remove_file(output_path);
            Err(e)
        }
    }
}

// ============================================================================
// 6. ANLIK LISTELEME (list_archive) VE PARALEL DOGRULAMA + ACMA (unpack_archive)
// ============================================================================

/// Arsivi tamamen okumadan yalnizca sonundaki merkezi dizin tablosunu dogrulayip listeler (<10 ms).
pub fn list_archive(
    archive_path: &Path,
    password: Option<&str>,
) -> io::Result<Vec<ArchiveEntryInfo>> {
    let (_file, _header, _keys, dir) = open_verified_directory(archive_path, password)?;
    let mut entries = Vec::with_capacity(dir.dirs.len() + dir.files.len());
    for d in dir.dirs {
        entries.push(ArchiveEntryInfo {
            path: d,
            is_dir: true,
            orig_size: 0,
            comp_size: 0,
        });
    }
    for f in dir.files {
        entries.push(ArchiveEntryInfo {
            path: f.path,
            is_dir: false,
            orig_size: f.orig_size,
            comp_size: f.comp_size,
        });
    }
    Ok(entries)
}

fn validate_directory_structure(dir: &ArchiveDirectory) -> io::Result<()> {
    for d in &dir.dirs {
        let _ = sanitize_archive_path(d)?;
    }
    for f in &dir.files {
        let _ = sanitize_archive_path(&f.path)?;
    }

    let mut expected_off = HEADER_LEN as u64;
    let mut total_blocks_orig: u64 = 0;
    for b in &dir.blocks {
        if b.offset != expected_off {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Arsiv blok ofsetleri tutarsiz",
            ));
        }
        if b.orig_len as usize > MAX_ALLOWED_SUPERBLOCK
            || b.comp_len as usize > MAX_ALLOWED_SUPERBLOCK + 65_536
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Gecersiz veya asiri buyuk super-blok boyutu",
            ));
        }
        expected_off = expected_off
            .checked_add(b.comp_len as u64 + TAG_LEN as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Blok ofset tasmasi"))?;
        total_blocks_orig = total_blocks_orig.saturating_add(b.orig_len as u64);
    }

    let expected_end = expected_off;
    let footer_dir_offset = dir
        .blocks
        .last()
        .map(|b| b.offset + b.comp_len as u64 + TAG_LEN as u64)
        .unwrap_or(HEADER_LEN as u64);
    if expected_end != footer_dir_offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Blok zinciri sonu dizin baslangici ile uyusmuyor",
        ));
    }

    let files_sum: u64 = dir.files.iter().map(|f| f.orig_size).sum();
    if files_sum != dir.total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Dizin toplam boyutu dosya boyutlariyla uyusmuyor",
        ));
    }

    if dir.layout == V5_LAYOUT_DEDUP {
        let unique_sum: u64 = dir.unique_lens.iter().map(|&l| l as u64).sum();
        if unique_sum != total_blocks_orig || dir.recipes.len() != dir.files.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Tekillestirilmis parca tablosu bozuk",
            ));
        }
        for (idx, rec) in dir.recipes.iter().enumerate() {
            let mut rec_sum: u64 = 0;
            for &cid in rec {
                let ul = *dir.unique_lens.get(cid as usize).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Gecersiz parca kimligi")
                })?;
                rec_sum = rec_sum.saturating_add(ul as u64);
            }
            if rec_sum != dir.files[idx].orig_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Dosya parca recetesi boyutu uyusmuyor",
                ));
            }
        }
    } else if total_blocks_orig != dir.total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Veri blok toplami dizin boyutuyla uyusmuyor",
        ));
    }

    Ok(())
}

/// Arsivi diske yazmadan yalnizca merkezi dizin + tum super-bloklarin BLAKE3-MAC butunlugunu dogrular.
pub fn verify_archive<F>(
    archive_path: &Path,
    password: Option<&str>,
    mut on_progress: F,
) -> io::Result<VerifyStats>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let (_file, header, keys, dir) = open_verified_directory(archive_path, password)?;
    validate_directory_structure(&dir)?;
    verify_all_blocks_parallel(archive_path, &header, &keys, &dir.blocks, &mut on_progress)?;
    Ok(VerifyStats {
        file_count: dir.files.len() as u32,
        dir_count: dir.dirs.len() as u32,
        verified_bytes: dir.total_bytes,
        block_count: dir.blocks.len() as u32,
    })
}

/// Parolayi/butunlugu N cekirdekte BLAKE3-MAC ile dogrular, ardindan arsivi paralel acar.
pub fn unpack_archive<F>(
    archive_path: &Path,
    target_dir: &Path,
    password: Option<&str>,
    mut on_progress: F,
) -> io::Result<UnpackStats>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let (_file, header, keys, dir) = open_verified_directory(archive_path, password)?;

    // 1. Tum guvenlik ve yapi sinirlarini cikarma oncesinde denetle
    validate_directory_structure(&dir)?;

    // 2. Tum super-bloklarin BLAKE3-MAC dogrulamasini hedef klasor yaratilmadan PARALEL yap
    verify_all_blocks_parallel(archive_path, &header, &keys, &dir.blocks, &mut on_progress)?;

    // 3. Hedef klasoru olustur ve dosyalari paralel coz + diske yaz
    fs::create_dir_all(target_dir)?;

    let mut dir_count = 0u32;
    for d in &dir.dirs {
        let rel = sanitize_archive_path(d)?;
        fs::create_dir_all(target_dir.join(rel))?;
        dir_count += 1;
    }

    let file_count = dir.files.len() as u32;
    for f in &dir.files {
        let rel = sanitize_archive_path(&f.path)?;
        let out_path = target_dir.join(rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if f.orig_size == 0 {
            File::create(&out_path)?;
        }
    }

    if dir.blocks.is_empty() {
        let _ = on_progress(ArchiveProgress {
            stage: ProgressStage::Unpacking,
            percent: 100.0,
            processed_bytes: 0,
            total_bytes: 0,
            current_item: "Tamamlandi".to_string(),
        });
        return Ok(UnpackStats {
            file_count,
            dir_count,
            extracted_bytes: 0,
        });
    }

    unpack_blocks_parallel(archive_path, target_dir, &header, &keys, &dir, &mut on_progress)?;

    Ok(UnpackStats {
        file_count,
        dir_count,
        extracted_bytes: dir.total_bytes,
    })
}

fn verify_all_blocks_parallel<F>(
    archive_path: &Path,
    header: &ParsedHeader,
    keys: &ArchiveKeys,
    blocks: &[BlockIndexEntry],
    on_progress: &mut F,
) -> io::Result<()>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    if blocks.is_empty() {
        return Ok(());
    }

    let total_verify_bytes: u64 = blocks.iter().map(|b| b.comp_len as u64).sum();
    let next_idx = Arc::new(AtomicUsize::new(0));
    let verified_bytes = Arc::new(AtomicU64::new(0));
    let cancelled = Arc::new(AtomicBool::new(false));
    let first_err: Arc<Mutex<Option<io::Error>>> = Arc::new(Mutex::new(None));

    let n_workers = worker_count().min(blocks.len());
    let done = Arc::new(AtomicBool::new(false));

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let next_i = Arc::clone(&next_idx);
            let done_bytes = Arc::clone(&verified_bytes);
            let cancel_f = Arc::clone(&cancelled);
            let err_slot = Arc::clone(&first_err);
            let hdr_raw = header.raw;
            let mac_key = keys.mac_key;

            handles.push(s.spawn(move || {
                let mut f = match File::open(archive_path) {
                    Ok(f) => f,
                    Err(e) => {
                        let mut g = err_slot.lock().unwrap();
                        if g.is_none() {
                            *g = Some(e);
                        }
                        cancel_f.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let mut buf = Vec::new();
                loop {
                    if cancel_f.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_i.fetch_add(1, Ordering::Relaxed);
                    if idx >= blocks.len() {
                        break;
                    }
                    let b = blocks[idx];
                    let total_read = b.comp_len as usize + TAG_LEN;
                    if buf.len() < total_read {
                        buf.resize(total_read, 0);
                    }
                    if let Err(e) = (|| -> io::Result<()> {
                        f.seek(SeekFrom::Start(b.offset))?;
                        f.read_exact(&mut buf[..total_read])?;
                        let (cipher, tag_slice) = buf[..total_read].split_at(b.comp_len as usize);
                        let aad = build_block_aad(&hdr_raw, b.orig_len);
                        let actual = crypto::compute_frame_mac(&mac_key, idx as u64, &aad, cipher);
                        if !crypto::ct_eq(&actual, tag_slice) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Arsiv veri blogu bozulmus veya degistirilmis (BLAKE3-MAC reddi).",
                            ));
                        }
                        Ok(())
                    })() {
                        let mut g = err_slot.lock().unwrap();
                        if g.is_none() {
                            *g = Some(e);
                        }
                        cancel_f.store(true, Ordering::Relaxed);
                        break;
                    }
                    done_bytes.fetch_add(b.comp_len as u64, Ordering::Relaxed);
                }
            }));
        }

        // Ana thread ilerleme raporlar
        while !done.load(Ordering::Relaxed) {
            let all_claimed = next_idx.load(Ordering::Relaxed) >= blocks.len();
            let v = verified_bytes.load(Ordering::Relaxed).min(total_verify_bytes);
            let pct = if total_verify_bytes > 0 {
                (v as f32 / total_verify_bytes as f32) * 100.0
            } else {
                100.0
            };
            if !on_progress(ArchiveProgress {
                stage: ProgressStage::Verifying,
                percent: pct.min(100.0),
                processed_bytes: v,
                total_bytes: total_verify_bytes,
                current_item: "Paralel BLAKE3-MAC dogrulaniyor...".to_string(),
            }) {
                cancelled.store(true, Ordering::Relaxed);
                let mut g = first_err.lock().unwrap();
                if g.is_none() {
                    *g = Some(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Dogrulama iptal edildi.",
                    ));
                }
                break;
            }
            if all_claimed && handles.iter().all(|h| h.is_finished()) {
                done.store(true, Ordering::Relaxed);
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }

        for h in handles {
            let _ = h.join();
        }
    });

    if let Some(e) = first_err.lock().unwrap().take() {
        return Err(e);
    }

    let _ = on_progress(ArchiveProgress {
        stage: ProgressStage::Verifying,
        percent: 100.0,
        processed_bytes: total_verify_bytes,
        total_bytes: total_verify_bytes,
        current_item: "Dogrulama tamamlandi".to_string(),
    });

    Ok(())
}

struct UnpackDone {
    seq: usize,
    plain: Vec<u8>,
}

fn unpack_blocks_parallel<F>(
    archive_path: &Path,
    target_dir: &Path,
    header: &ParsedHeader,
    keys: &ArchiveKeys,
    dir: &ArchiveDirectory,
    on_progress: &mut F,
) -> io::Result<()>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let n_workers = worker_count().min(dir.blocks.len().max(1));
    let cancelled = Arc::new(AtomicBool::new(false));
    let next_idx = Arc::new(AtomicUsize::new(0));
    let (done_tx, done_rx) = mpsc::sync_channel::<io::Result<UnpackDone>>(n_workers * 2);

    let blocks = &dir.blocks;

    let mut unpack_err: Option<io::Error> = None;

    thread::scope(|s| {
        let mut workers = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let next_i = Arc::clone(&next_idx);
            let tx = done_tx.clone();
            let cancel_f = Arc::clone(&cancelled);
            let enc_key = keys.enc_key;
            let nonce = header.nonce;

            workers.push(s.spawn(move || {
                let mut f = match File::open(archive_path) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        cancel_f.store(true, Ordering::Relaxed);
                        return;
                    }
                };

                loop {
                    if cancel_f.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_i.fetch_add(1, Ordering::Relaxed);
                    if idx >= blocks.len() {
                        break;
                    }
                    let b = blocks[idx];
                    let res = (|| -> io::Result<UnpackDone> {
                        let mut cipher = vec![0u8; b.comp_len as usize];
                        f.seek(SeekFrom::Start(b.offset))?;
                        f.read_exact(&mut cipher)?;

                        let frame_nonce = crypto::derive_frame_nonce(&nonce, idx as u64);
                        crypto::ChaCha20Stream::new(&enc_key, &frame_nonce, 1)
                            .apply_keystream(&mut cipher);

                        let plain = compress::decompress_block(&cipher, b.orig_len as usize)?;
                        Ok(UnpackDone { seq: idx, plain })
                    })();

                    let is_err = res.is_err();
                    if tx.send(res).is_err() || is_err {
                        cancel_f.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }));
        }
        drop(done_tx);

        let mut next_seq = 0usize;
        let mut pending: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        if dir.layout == V5_LAYOUT_DEDUP {
            let total_unique = dir.unique_lens.len();
            let mut ref_counts = vec![0u32; total_unique];
            for rec in &dir.recipes {
                for &cid in rec {
                    ref_counts[cid as usize] += 1;
                }
            }

            let mut files_by_chunk: Vec<Vec<(usize, usize)>> = vec![Vec::new(); total_unique];
            for (fidx, rec) in dir.recipes.iter().enumerate() {
                for (pos, &cid) in rec.iter().enumerate() {
                    files_by_chunk[cid as usize].push((fidx, pos));
                }
            }

            let mut file_parts: Vec<Vec<Option<Vec<u8>>>> = dir
                .recipes
                .iter()
                .map(|r| vec![None; r.len()])
                .collect();
            let mut file_rem_parts: Vec<usize> = dir.recipes.iter().map(|r| r.len()).collect();
            let mut shared_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
            let mut rem_uses = ref_counts;

            let mut next_cid = 0usize;
            let mut block_buf = Vec::new();
            let mut block_pos = 0usize;
            let mut processed_bytes: u64 = 0;

            'dedup_loop: for msg in done_rx {
                let item = match msg {
                    Ok(ok) => ok,
                    Err(e) => {
                        cancelled.store(true, Ordering::Relaxed);
                        unpack_err = Some(e);
                        break;
                    }
                };
                pending.insert(item.seq, item.plain);

                while let Some(plain) = pending.remove(&next_seq) {
                    next_seq += 1;
                    block_buf.extend_from_slice(&plain);

                    while next_cid < total_unique {
                        let clen = dir.unique_lens[next_cid] as usize;
                        if block_buf.len() - block_pos < clen {
                            break;
                        }
                        let chunk_data = block_buf[block_pos..block_pos + clen].to_vec();
                        block_pos += clen;

                        let uses = rem_uses[next_cid];
                        if uses == 1 {
                            let (fidx, pos) = files_by_chunk[next_cid][0];
                            file_parts[fidx][pos] = Some(chunk_data);
                            file_rem_parts[fidx] -= 1;
                            if file_rem_parts[fidx] == 0 {
                                if let Err(e) = flush_dedup_file(
                                    target_dir,
                                    &dir.files[fidx],
                                    &dir.recipes[fidx],
                                    &mut file_parts[fidx],
                                    &shared_cache,
                                    &mut rem_uses,
                                    &mut processed_bytes,
                                    dir.total_bytes,
                                    on_progress,
                                ) {
                                    cancelled.store(true, Ordering::Relaxed);
                                    unpack_err = Some(e);
                                    break 'dedup_loop;
                                }
                            }
                        } else if uses > 1 {
                            shared_cache.insert(next_cid as u32, Arc::new(chunk_data));
                            for &(fidx, _pos) in &files_by_chunk[next_cid] {
                                file_rem_parts[fidx] -= 1;
                                if file_rem_parts[fidx] == 0 {
                                    if let Err(e) = flush_dedup_file(
                                        target_dir,
                                        &dir.files[fidx],
                                        &dir.recipes[fidx],
                                        &mut file_parts[fidx],
                                        &shared_cache,
                                        &mut rem_uses,
                                        &mut processed_bytes,
                                        dir.total_bytes,
                                        on_progress,
                                    ) {
                                        cancelled.store(true, Ordering::Relaxed);
                                        unpack_err = Some(e);
                                        break 'dedup_loop;
                                    }
                                    shared_cache.retain(|&cid_k, _| rem_uses[cid_k as usize] > 0);
                                }
                            }
                        }
                        next_cid += 1;
                    }

                    if block_pos == block_buf.len() {
                        block_buf.clear();
                        block_pos = 0;
                    } else if block_pos > 1024 * 1024 {
                        block_buf.drain(..block_pos);
                        block_pos = 0;
                    }
                }
            }
        } else {
            // V5_LAYOUT_DIRECT: sirali cozulmus bloklari dogrudan hedef dosyalara yaz
            let mut file_idx = 0usize;
            while file_idx < dir.files.len() && dir.files[file_idx].orig_size == 0 {
                file_idx += 1;
            }
            let mut cur_writer: Option<BufWriter<File>> = None;
            let mut cur_file_left: u64 = 0;
            let mut processed_bytes: u64 = 0;

            'direct_loop: for msg in done_rx {
                let item = match msg {
                    Ok(ok) => ok,
                    Err(e) => {
                        cancelled.store(true, Ordering::Relaxed);
                        unpack_err = Some(e);
                        break;
                    }
                };
                pending.insert(item.seq, item.plain);

                while let Some(plain) = pending.remove(&next_seq) {
                    next_seq += 1;
                    let mut pos = 0usize;

                    while pos < plain.len() {
                        while cur_file_left == 0 {
                            if let Some(mut w) = cur_writer.take() {
                                if let Err(e) = w.flush() {
                                    cancelled.store(true, Ordering::Relaxed);
                                    unpack_err = Some(e);
                                    break 'direct_loop;
                                }
                            }
                            if file_idx >= dir.files.len() {
                                break;
                            }
                            let fmeta = &dir.files[file_idx];
                            file_idx += 1;
                            if fmeta.orig_size == 0 {
                                continue;
                            }
                            let rel = match sanitize_archive_path(&fmeta.path) {
                                Ok(p) => p,
                                Err(e) => {
                                    cancelled.store(true, Ordering::Relaxed);
                                    unpack_err = Some(e);
                                    break 'direct_loop;
                                }
                            };
                            let f = match File::create(target_dir.join(rel)) {
                                Ok(f) => f,
                                Err(e) => {
                                    cancelled.store(true, Ordering::Relaxed);
                                    unpack_err = Some(e);
                                    break 'direct_loop;
                                }
                            };
                            cur_writer = Some(BufWriter::with_capacity(512 * 1024, f));
                            cur_file_left = fmeta.orig_size;
                        }

                        if cur_file_left == 0 {
                            break;
                        }

                        let take = (plain.len() - pos).min(cur_file_left as usize);
                        if let Some(w) = cur_writer.as_mut() {
                            if let Err(e) = w.write_all(&plain[pos..pos + take]) {
                                cancelled.store(true, Ordering::Relaxed);
                                unpack_err = Some(e);
                                break 'direct_loop;
                            }
                        }
                        pos += take;
                        cur_file_left -= take as u64;
                        processed_bytes += take as u64;
                    }

                    let pct = if dir.total_bytes > 0 {
                        ((processed_bytes as f32 / dir.total_bytes as f32) * 100.0).min(100.0)
                    } else {
                        100.0
                    };
                    if !on_progress(ArchiveProgress {
                        stage: ProgressStage::Unpacking,
                        percent: pct,
                        processed_bytes,
                        total_bytes: dir.total_bytes,
                        current_item: dir
                            .files
                            .get(file_idx.saturating_sub(1))
                            .map(|f| f.path.clone())
                            .unwrap_or_else(|| "Cikariliyor...".to_string()),
                    }) {
                        cancelled.store(true, Ordering::Relaxed);
                        unpack_err = Some(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "Cikarma iptal edildi.",
                        ));
                        break 'direct_loop;
                    }
                }
            }

            if unpack_err.is_none() {
                if let Some(mut w) = cur_writer.take() {
                    if let Err(e) = w.flush() {
                        unpack_err = Some(e);
                    }
                }
            }
        }

        for h in workers {
            let _ = h.join();
        }
    });

    if let Some(e) = unpack_err {
        return Err(e);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flush_dedup_file<F>(
    target_dir: &Path,
    fmeta: &DirFileRecord,
    recipe: &[u32],
    parts: &mut [Option<Vec<u8>>],
    shared_cache: &HashMap<u32, Arc<Vec<u8>>>,
    rem_uses: &mut [u32],
    processed_bytes: &mut u64,
    total_bytes: u64,
    on_progress: &mut F,
) -> io::Result<()>
where
    F: FnMut(ArchiveProgress) -> bool,
{
    let rel = sanitize_archive_path(&fmeta.path)?;
    let f = File::create(target_dir.join(rel))?;
    let mut w = BufWriter::with_capacity(512 * 1024, f);

    for (pos, &cid) in recipe.iter().enumerate() {
        if let Some(own) = parts[pos].take() {
            w.write_all(&own)?;
            rem_uses[cid as usize] -= 1;
        } else if let Some(shared) = shared_cache.get(&cid) {
            w.write_all(shared)?;
            rem_uses[cid as usize] -= 1;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Eksik dedup veri parcasi",
            ));
        }
    }
    w.flush()?;

    *processed_bytes += fmeta.orig_size;
    let pct = if total_bytes > 0 {
        ((*processed_bytes as f32 / total_bytes as f32) * 100.0).min(100.0)
    } else {
        100.0
    };
    if !on_progress(ArchiveProgress {
        stage: ProgressStage::Unpacking,
        percent: pct,
        processed_bytes: *processed_bytes,
        total_bytes,
        current_item: fmeta.path.clone(),
    }) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Cikarma iptal edildi.",
        ));
    }
    Ok(())
}

// ============================================================================
// 7. BASLIK / DIZIN INCELEME VE GUVENLIK
// ============================================================================

/// Arsive parola gerekip gerekmedigini ve surumunu aninda (okumadan) okur.
pub fn peek_archive(archive_path: &Path) -> io::Result<ArchiveHeaderInfo> {
    let mut file = File::open(archive_path)?;
    let total_len = file.metadata()?.len();
    let header = read_and_validate_header(&mut file, total_len)?;

    Ok(ArchiveHeaderInfo {
        version: header.version,
        needs_password: (header.flags & FLAG_CUSTOM_PASS) != 0,
        archive_bytes: total_len,
    })
}

fn read_and_validate_header(file: &mut File, total_len: u64) -> io::Result<ParsedHeader> {
    if total_len < MIN_ARCHIVE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Dosya gecerli bir UGR v5 arsivi degil (boyut cok kucuk).",
        ));
    }

    let mut raw = [0u8; HEADER_LEN];
    file.read_exact(&mut raw)?;

    if &raw[0..4] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Gecersiz dosya imzasi (UGR arsivi degil).",
        ));
    }

    let version = raw[4];
    if version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Desteklenmeyen arsiv surumu: v{} (yalnizca UGR v{} desteklenir).",
                version, VERSION
            ),
        ));
    }

    let flags = raw[5];
    if (flags & !FLAG_CUSTOM_PASS) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bilinmeyen arsiv baslik bayraklari.",
        ));
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[6..22]);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[22..34]);

    Ok(ParsedHeader {
        version,
        flags,
        salt,
        nonce,
        raw,
    })
}

fn read_and_validate_footer(file: &mut File, total_len: u64) -> io::Result<ParsedFooter> {
    file.seek(SeekFrom::Start(total_len - FOOTER_LEN as u64))?;
    let mut fbuf = [0u8; FOOTER_LEN];
    file.read_exact(&mut fbuf)?;

    if &fbuf[FOOTER_LEN - 4..] != FOOTER_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bozuk veya eksik UGR v5 alt bilgisi.",
        ));
    }

    let dir_offset = u64::from_le_bytes(fbuf[0..8].try_into().unwrap());
    let dir_comp_len = u32::from_le_bytes(fbuf[8..12].try_into().unwrap());
    let dir_orig_len = u32::from_le_bytes(fbuf[12..16].try_into().unwrap());
    let mut dir_tag = [0u8; TAG_LEN];
    dir_tag.copy_from_slice(&fbuf[16..48]);

    if dir_offset < HEADER_LEN as u64
        || dir_comp_len as usize > MAX_ALLOWED_DIR_BLOB
        || dir_orig_len as usize > MAX_ALLOWED_DIR_BLOB
        || dir_offset.checked_add(dir_comp_len as u64) != Some(total_len - FOOTER_LEN as u64)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Gecersiz arsiv dizin ofseti veya boyutu.",
        ));
    }

    Ok(ParsedFooter {
        dir_offset,
        dir_comp_len,
        dir_orig_len,
        dir_tag,
    })
}

fn open_verified_directory(
    archive_path: &Path,
    password: Option<&str>,
) -> io::Result<(File, ParsedHeader, ArchiveKeys, ArchiveDirectory)> {
    let mut file = File::open(archive_path)?;
    let total_len = file.metadata()?.len();
    let header = read_and_validate_header(&mut file, total_len)?;
    let footer = read_and_validate_footer(&mut file, total_len)?;

    let needs_pass = (header.flags & FLAG_CUSTOM_PASS) != 0;
    let pass_bytes = if needs_pass {
        match password {
            Some(p) if !p.is_empty() => Some(p.as_bytes()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Bu arsiv parola korumali. Lutfen parola girin.",
                ));
            }
        }
    } else {
        None
    };

    let keys = crypto::derive_archive_keys(pass_bytes, &header.salt)?;

    file.seek(SeekFrom::Start(footer.dir_offset))?;
    let mut dir_blob = vec![0u8; footer.dir_comp_len as usize];
    file.read_exact(&mut dir_blob)?;

    let dir_aad = build_dir_aad(
        &header.raw,
        footer.dir_offset,
        footer.dir_orig_len,
        footer.dir_comp_len,
    );
    crypto::open_frame_in_place(
        &keys.enc_key,
        &keys.mac_key,
        &header.nonce,
        DIR_FRAME_ID,
        &dir_aad,
        &mut dir_blob,
        &footer.dir_tag,
    )?;

    let dir_plain = compress::decompress_block(&dir_blob, footer.dir_orig_len as usize)?;
    let dir = parse_directory_payload(&dir_plain)?;

    // Alt bilgideki dir_offset ile blok sonunu dogrula
    let expected_dir_off = dir
        .blocks
        .last()
        .map(|b| b.offset + b.comp_len as u64 + TAG_LEN as u64)
        .unwrap_or(HEADER_LEN as u64);
    if expected_dir_off != footer.dir_offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Dizin ofseti veri bloklariyla uyusmuyor",
        ));
    }

    Ok((file, header, keys, dir))
}

fn parse_directory_payload(raw: &[u8]) -> io::Result<ArchiveDirectory> {
    let mut c = ByteCursor::new(raw);
    let layout = c.read_u8()?;
    if layout != V5_LAYOUT_DIRECT && layout != V5_LAYOUT_DEDUP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bilinmeyen arsiv govde duzeni",
        ));
    }

    let dir_count = c.read_u32()? as usize;
    let mut dirs = Vec::with_capacity(dir_count.min(4096));
    for _ in 0..dir_count {
        dirs.push(c.read_str_u16()?);
    }

    let file_count = c.read_u32()? as usize;
    let mut files = Vec::with_capacity(file_count.min(4096));
    for _ in 0..file_count {
        let path = c.read_str_u16()?;
        let orig_size = c.read_u64()?;
        let comp_size = c.read_u64()?;
        files.push(DirFileRecord {
            path,
            orig_size,
            comp_size,
        });
    }

    let total_bytes = c.read_u64()?;
    let block_count = c.read_u32()? as usize;
    let mut blocks = Vec::with_capacity(block_count.min(4096));
    for _ in 0..block_count {
        let offset = c.read_u64()?;
        let orig_len = c.read_u32()?;
        let comp_len = c.read_u32()?;
        blocks.push(BlockIndexEntry {
            offset,
            orig_len,
            comp_len,
        });
    }

    let mut unique_lens = Vec::new();
    let mut recipes = Vec::new();
    if layout == V5_LAYOUT_DEDUP {
        let unique_count = c.read_u32()? as usize;
        unique_lens.reserve(unique_count.min(65_536));
        for _ in 0..unique_count {
            unique_lens.push(c.read_u32()?);
        }
        recipes.reserve(file_count.min(4096));
        for _ in 0..file_count {
            let rlen = c.read_u32()? as usize;
            let mut rec = Vec::with_capacity(rlen.min(1024));
            for _ in 0..rlen {
                rec.push(c.read_u32()?);
            }
            recipes.push(rec);
        }
    }

    if c.remaining() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Arsiv dizininde beklenmeyen ek veri",
        ));
    }

    Ok(ArchiveDirectory {
        layout,
        dirs,
        files,
        total_bytes,
        blocks,
        unique_lens,
        recipes,
    })
}

fn normalize_target_path(p: &Path) -> Option<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    Some(abs)
}

fn collect_entries(
    root: &Path,
    current: &Path,
    skip_output: Option<&Path>,
    seen_names: &mut HashSet<String>,
    out: &mut Vec<CollectedEntry>,
) -> io::Result<()> {
    if let Some(skip) = skip_output {
        if let Some(cur_abs) = normalize_target_path(current) {
            if cur_abs == skip {
                return Ok(());
            }
        }
    }

    let meta = fs::symlink_metadata(current)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }

    let archive_name = build_archive_name(root, current)?;
    if current.is_file() {
        if !seen_names.insert(archive_name.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Cakisan arsiv yolu: {}", archive_name),
            ));
        }
        let size = fs::metadata(current)?.len();
        out.push(CollectedEntry::File {
            disk_path: current.to_path_buf(),
            archive_path: archive_name,
            size,
        });
    } else if current.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(current)?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        children.sort();

        if children.is_empty() {
            if seen_names.insert(archive_name.clone()) {
                out.push(CollectedEntry::Dir {
                    archive_path: archive_name,
                });
            }
        } else {
            for child in children {
                collect_entries(root, &child, skip_output, seen_names, out)?;
            }
        }
    }

    Ok(())
}

fn build_archive_name(root: &Path, current: &Path) -> io::Result<String> {
    if root == current {
        let name = current
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Gecersiz dosya/klasor adi"))?
            .to_string_lossy()
            .into_owned();
        Ok(name)
    } else {
        let rel = current
            .strip_prefix(root)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Goreli yol hesaplanamadi"))?;
        let rel_str = path_to_unix_string(rel);
        match root.file_name() {
            Some(base) => Ok(format!("{}/{}", base.to_string_lossy(), rel_str)),
            None => Ok(rel_str),
        }
    }
}

fn path_to_unix_string(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Zip Slip saldirisini engeller ("../", kok dizin, surucu harfi veya ters egik cizgiyi reddeder).
pub fn sanitize_archive_path(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Guvenlik ihlali: gecersiz arsiv yolu ({})", raw),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Guvenlik ihlali: tehlikeli yol bileseni ({})", raw),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Bos arsiv yolu"));
    }
    Ok(clean)
}

// ============================================================================
// 8. ENTEGRASYON VE GUVENLIK TESTLERI (cargo test --release)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("ugr_v5_test_{}_{}_{}", label, std::process::id(), id));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_roundtrip_multichunk_nested_and_empty_items() {
        let tmp = TempTestDir::new("roundtrip");
        let src_dir = tmp.0.join("proje");
        fs::create_dir_all(src_dir.join("alt/bos_klasor")).unwrap();

        let big_data: Vec<u8> = b"UGR-v5-Streaming-Test-Satiri-1234567890\n"
            .iter()
            .copied()
            .cycle()
            .take(1_500_000)
            .collect();
        fs::write(src_dir.join("buyuk.log"), &big_data).unwrap();
        fs::write(src_dir.join("alt/bos.txt"), b"").unwrap();

        let archive = tmp.0.join("yedek.ugr");
        let stats = pack_archive(
            &archive,
            &[src_dir.clone()],
            None,
            CompressionLevel::Normal,
            |_| true,
        )
        .unwrap();

        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.dir_count, 1);
        assert!(stats.archive_bytes < 50_000);

        let info = peek_archive(&archive).unwrap();
        assert_eq!(info.version, 5);
        assert!(!info.needs_password);

        let out_dir = tmp.0.join("acilan");
        let unpack = unpack_archive(&archive, &out_dir, None, |_| true).unwrap();
        assert_eq!(unpack.file_count, 2);
        assert_eq!(unpack.dir_count, 1);
        assert_eq!(fs::read(out_dir.join("proje/buyuk.log")).unwrap(), big_data);
        assert_eq!(fs::read(out_dir.join("proje/alt/bos.txt")).unwrap(), b"");
        assert!(out_dir.join("proje/alt/bos_klasor").is_dir());
    }

    #[test]
    fn test_fastcdc_dedup_dwg_bak_all_levels() {
        let tmp = TempTestDir::new("dedup");
        let proj = tmp.0.join("mimari");
        fs::create_dir_all(&proj).unwrap();

        let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut dwg = vec![0u8; 600_000];
        for b in &mut dwg {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        let mut bak = dwg.clone();
        bak.splice(300_000..300_000, vec![0x42u8; 137]);

        fs::write(proj.join("proje.dwg"), &dwg).unwrap();
        fs::write(proj.join("proje.bak"), &bak).unwrap();

        for level in [
            CompressionLevel::Fast,
            CompressionLevel::Normal,
            CompressionLevel::Max,
        ] {
            let arc = tmp.0.join(format!("dedup_{:?}.ugr", level));
            let stats = pack_archive(&arc, &[proj.clone()], Some("Test!"), level, |_| true).unwrap();
            assert!(
                stats.archive_bytes < 800_000,
                "FastCDC tekillestirme calismaliydi ({:?}): {} B",
                level,
                stats.archive_bytes
            );

            let out = tmp.0.join(format!("out_{:?}", level));
            unpack_archive(&arc, &out, Some("Test!"), |_| true).unwrap();
            assert_eq!(fs::read(out.join("mimari/proje.dwg")).unwrap(), dwg);
            assert_eq!(fs::read(out.join("mimari/proje.bak")).unwrap(), bak);
        }
    }

    #[test]
    fn test_password_protection_and_wrong_password_blocks_extraction() {
        let tmp = TempTestDir::new("pass");
        let secret_file = tmp.0.join("gizli_not.txt");
        fs::write(&secret_file, b"Cok gizli proje verisi!").unwrap();

        let archive = tmp.0.join("kilitli.ugr");
        pack_archive(
            &archive,
            &[secret_file.clone()],
            Some("Antalya2026!"),
            CompressionLevel::Fast,
            |_| true,
        )
        .unwrap();

        assert!(peek_archive(&archive).unwrap().needs_password);

        let bad_dir = tmp.0.join("yanlis_deneme");
        let err = unpack_archive(&archive, &bad_dir, Some("YanlisParola"), |_| true);
        assert!(err.is_err());
        assert!(!bad_dir.exists());

        let good_dir = tmp.0.join("dogru_acilan");
        unpack_archive(&archive, &good_dir, Some("Antalya2026!"), |_| true).unwrap();
        assert_eq!(
            fs::read(good_dir.join("gizli_not.txt")).unwrap(),
            b"Cok gizli proje verisi!"
        );
    }

    #[test]
    fn test_tampered_bytes_rejected_everywhere() {
        let tmp = TempTestDir::new("tamper");
        let f = tmp.0.join("veri.txt");
        fs::write(&f, b"Tek bit bile degisse yakalanmali. ".repeat(500)).unwrap();

        let archive = tmp.0.join("saglam.ugr");
        pack_archive(&archive, &[f], None, CompressionLevel::Normal, |_| true).unwrap();
        let orig_bytes = fs::read(&archive).unwrap();

        // 1. Baslik salt, 2. Veri blogu ortasi, 3. Dizin bolgesi, 4. Alt bilgi MAC
        let positions = [
            10usize,
            HEADER_LEN + 20,
            orig_bytes.len() - FOOTER_LEN - 10,
            orig_bytes.len() - 10,
        ];
        for (idx, pos) in positions.iter().enumerate() {
            let mut corrupted = orig_bytes.clone();
            corrupted[*pos] ^= 0x01;
            let bad_arc = tmp.0.join(format!("bozuk_{}.ugr", idx));
            fs::write(&bad_arc, &corrupted).unwrap();
            let out = tmp.0.join(format!("cikti_{}", idx));
            assert!(
                unpack_archive(&bad_arc, &out, None, |_| true).is_err(),
                "Pozisyon {} bozulmasi reddedilmeliydi",
                pos
            );
            assert!(!out.exists(), "Bozuk arsivde hedef klasor yaratilmamali");
        }
    }

    #[test]
    fn test_zip_binary_obfuscation_and_avalanche_effect() {
        let tmp = TempTestDir::new("zip_obf");
        let fake_zip = tmp.0.join("gizli_belge.zip");
        let mut content = b"PK\x03\x04\x14\x00\x00\x00gizli_dosya_adi.pdf".to_vec();
        content.extend_from_slice(&[0xAA; 2048]);
        fs::write(&fake_zip, &content).unwrap();

        let arc1 = tmp.0.join("a1.ugr");
        let arc2 = tmp.0.join("a2.ugr");
        pack_archive(&arc1, &[fake_zip.clone()], Some("1234"), CompressionLevel::Normal, |_| true)
            .unwrap();
        pack_archive(&arc2, &[fake_zip], Some("1234"), CompressionLevel::Normal, |_| true).unwrap();

        let b1 = fs::read(&arc1).unwrap();
        let b2 = fs::read(&arc2).unwrap();

        assert_ne!(b1, b2);
        assert!(!b1.windows(4).any(|w| w == b"PK\x03\x04"));
        assert!(!b1.windows(15).any(|w| w == b"gizli_belge.zip"));
    }

    #[test]
    fn test_instant_list_accurate_comp_size_and_zip_slip_guard() {
        let tmp = TempTestDir::new("list");
        let dir = tmp.0.join("karisik");
        fs::create_dir_all(&dir).unwrap();

        // Sikisan metin + sikismayan rastgele ikili ayni arsivde farkli oranlar gostermeli
        let text_data = b"UGR v5 dogru sikistirma orani testi ".repeat(800);
        let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
        let mut rand_data = vec![0u8; 32_768];
        for b in &mut rand_data {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        fs::write(dir.join("metin.txt"), &text_data).unwrap();
        fs::write(dir.join("rastgele.jpg"), &rand_data).unwrap();

        let archive = tmp.0.join("liste.ugr");
        pack_archive(&archive, &[dir], None, CompressionLevel::Normal, |_| true).unwrap();

        let items = list_archive(&archive, None).unwrap();
        assert_eq!(items.len(), 2);
        let txt_info = items.iter().find(|i| i.path.ends_with("metin.txt")).unwrap();
        let jpg_info = items.iter().find(|i| i.path.ends_with("rastgele.jpg")).unwrap();

        assert!(txt_info.comp_size < txt_info.orig_size / 10);
        assert!(jpg_info.comp_size >= jpg_info.orig_size);

        assert!(sanitize_archive_path("../disari.txt").is_err());
        assert!(sanitize_archive_path("/etc/passwd").is_err());
        assert!(sanitize_archive_path("klasor\\ters.txt").is_err());
        assert!(sanitize_archive_path("guvenli/dosya.txt").is_ok());
    }

    #[test]
    fn test_cancellation_removes_partial_archive() {
        let tmp = TempTestDir::new("cancel");
        let big = tmp.0.join("buyuk.bin");
        fs::write(&big, vec![0x55u8; 9_000_000]).unwrap();

        let archive = tmp.0.join("yarim.ugr");
        let mut chunks_seen = 0;
        let res = pack_archive(&archive, &[big], None, CompressionLevel::Store, |p| {
            if p.stage == ProgressStage::Packing {
                chunks_seen += 1;
                return chunks_seen < 2;
            }
            true
        });

        assert!(res.is_err());
        assert!(!archive.exists(), "Iptal edilen yarim arsiv silinmis olmali");
    }

    #[test]
    fn test_verify_archive_ok_and_corrupted() {
        let tmp = TempTestDir::new("verify");
        let f = tmp.0.join("ornek.txt");
        let payload = b"BLAKE3 butunluk dogrulama testi. ".repeat(300);
        fs::write(&f, &payload).unwrap();

        let archive = tmp.0.join("dogrula.ugr");
        pack_archive(&archive, &[f], Some("Gizli!"), CompressionLevel::Fast, |_| true).unwrap();

        let stats = verify_archive(&archive, Some("Gizli!"), |_| true).unwrap();
        assert_eq!(stats.file_count, 1);
        assert_eq!(stats.verified_bytes, payload.len() as u64);
        assert!(stats.block_count >= 1);

        // Yanlis parola reddedilmeli
        assert!(verify_archive(&archive, Some("Yanlis"), |_| true).is_err());

        // Veri blogu bozulmasi diske yazmadan yakalanmali
        let mut bytes = fs::read(&archive).unwrap();
        bytes[HEADER_LEN + 12] ^= 0x80;
        let bad = tmp.0.join("bozuk_dogrula.ugr");
        fs::write(&bad, &bytes).unwrap();
        assert!(verify_archive(&bad, Some("Gizli!"), |_| true).is_err());
    }
}
