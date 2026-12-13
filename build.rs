use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const ICON_SIZES: [usize; 5] = [16, 32, 48, 64, 256];

struct IconImage {
    width: u8,  // 0 = 256 px
    height: u8, // 0 = 256 px
    color_count: u8,
    planes: u16,
    bit_count: u16,
    data: Vec<u8>,
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=custom.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let custom_ico = manifest_dir.join("custom.ico");

    let images = if custom_ico.exists() {
        let bytes = fs::read(&custom_ico).expect("custom.ico okunamadi");
        parse_ico(&bytes).expect("custom.ico gecerli bir .ico dosyasi degil")
    } else {
        let generated: Vec<IconImage> = ICON_SIZES.iter().map(|&sz| render_ugr_icon(sz)).collect();
        // Onizleme icin proje klasorune de ugr_icon.ico olarak kaydet
        let preview_ico = build_ico_file(&generated);
        let _ = fs::write(manifest_dir.join("ugr_icon.ico"), preview_ico);
        generated
    };

    let coff_obj = build_x64_coff_rsrc(&images);
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj_path = out_dir.join("ugr_icon_res.o");
    fs::write(&obj_path, coff_obj).expect("Ikon kaynak dosyasi yazilamadi");

    // Yalnizca ana .exe ciktisina gom (0 dis kutuphane)
    println!(
        "cargo:rustc-link-arg-bin=ugr_archiver={}",
        obj_path.display()
    );
}

// ============================================================================
// 1. SDF VEKTOR IKON CIZICI (4x4 SUPERSAMPLING - PURUZSUZ KENARLAR)
// ============================================================================

#[inline]
fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    let out_d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let in_d = qx.max(qy).min(0.0);
    out_d + in_d - r
}

#[inline]
fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

#[inline]
fn lerp_rgb(c1: [f32; 3], c2: [f32; 3], t: f32) -> [f32; 3] {
    [
        lerp(c1[0], c2[0], t),
        lerp(c1[1], c2[1], t),
        lerp(c1[2], c2[2], t),
    ]
}

fn sample_icon(x: f32, y: f32) -> [f32; 4] {
    // 1. Dis yuvarlatilmis koyu kart
    let d_card = sd_rounded_box(x, y, 0.90, 0.90, 0.28);
    if d_card > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    // Derin gece mavisi arka plan gecisi
    let diag = ((x + y) * 0.25 + 0.5).clamp(0.0, 1.0);
    let mut col = lerp_rgb([29.0, 39.0, 68.0], [13.0, 18.0, 31.0], diag);

    // Ortada yumusak mavi arka isilti
    let glow_d = x.hypot(y - 0.06);
    let glow = (1.0 - glow_d / 0.85).clamp(0.0, 1.0).powi(2) * 0.32;
    col = lerp_rgb(col, [79.0, 134.0, 255.0], glow);

    // Parlak ince dis cerceve
    if d_card > -0.065 {
        let rim_t = (y * 0.5 + 0.5).clamp(0.0, 1.0);
        let rim_col = lerp_rgb([102.0, 152.0, 255.0], [45.0, 64.0, 114.0], rim_t);
        col = lerp_rgb(col, rim_col, 0.85);
    }

    // 2. Kilit halkasi (ust kemer + ayaklar)
    let d_shackle = if y < -0.22 {
        (x.hypot(y + 0.22) - 0.26).abs() - 0.072
    } else {
        sd_rounded_box(x.abs() - 0.26, y + 0.09, 0.072, 0.145, 0.02)
    };
    if d_shackle <= 0.0 {
        let st = ((y + 0.56) / 0.62).clamp(0.0, 1.0);
        col = lerp_rgb([162.0, 232.0, 255.0], [88.0, 150.0, 255.0], st);
    }

    // 3. Kilit / kasa govdesi (elektrik mavisi gecis)
    let d_body = sd_rounded_box(x, y - 0.24, 0.49, 0.35, 0.13);
    if d_body <= 0.0 {
        let bt = ((y + 0.11) / 0.70).clamp(0.0, 1.0);
        col = lerp_rgb([96.0, 146.0, 255.0], [42.0, 86.0, 224.0], bt);

        // Ust kenarda hafif cam parlakligi
        if d_body > -0.045 && y < 0.02 {
            col = lerp_rgb(col, [186.0, 220.0, 255.0], 0.55);
        }

        // 4. Ortadaki anahtar deligi oyugu
        let d_hole_top = x.hypot(y - 0.175) - 0.105;
        let d_hole_stem = sd_rounded_box(x, y - 0.315, 0.048, 0.12, 0.032);
        let d_hole = d_hole_top.min(d_hole_stem);
        if d_hole <= 0.0 {
            col = [16.0, 22.0, 38.0];
        } else if d_hole < 0.032 {
            col = lerp_rgb(col, [160.0, 206.0, 255.0], 0.45);
        }
    }

    [col[0], col[1], col[2], 1.0]
}

fn render_ugr_icon(size: usize) -> IconImage {
    let xor_bytes = size * size * 4;
    let and_stride = ((size + 31) / 32) * 4;
    let and_bytes = and_stride * size;
    let mut dib = Vec::with_capacity(40 + xor_bytes + and_bytes);

    // BITMAPINFOHEADER (40 bayt)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount (32-bit BGRA)
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    dib.extend_from_slice(&(xor_bytes as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    let mut and_mask = vec![0u8; and_bytes];
    let inv = 1.0 / (size as f32);

    // DIB satirlari alttan uste (bottom-up) yazilir
    for (row_idx, py) in (0..size).rev().enumerate() {
        for px in 0..size {
            let mut sr = 0.0f32;
            let mut sg = 0.0f32;
            let mut sb = 0.0f32;
            let mut sa = 0.0f32;

            for sy in 0..4 {
                for sx in 0..4 {
                    let nx = ((px as f32 + (sx as f32 + 0.5) * 0.25) * inv) * 2.0 - 1.0;
                    let ny = ((py as f32 + (sy as f32 + 0.5) * 0.25) * inv) * 2.0 - 1.0;
                    let c = sample_icon(nx, ny);
                    sr += c[0] * c[3];
                    sg += c[1] * c[3];
                    sb += c[2] * c[3];
                    sa += c[3];
                }
            }

            let alpha_f = (sa / 16.0).clamp(0.0, 1.0);
            let (r, g, b) = if sa > 0.0001 {
                (
                    (sr / sa).round().clamp(0.0, 255.0) as u8,
                    (sg / sa).round().clamp(0.0, 255.0) as u8,
                    (sb / sa).round().clamp(0.0, 255.0) as u8,
                )
            } else {
                (0, 0, 0)
            };
            let a = (alpha_f * 255.0).round().clamp(0.0, 255.0) as u8;

            // BGRA sirasi
            dib.push(b);
            dib.push(g);
            dib.push(r);
            dib.push(a);

            if a < 128 {
                let byte_i = row_idx * and_stride + (px / 8);
                let bit = 7 - (px % 8);
                and_mask[byte_i] |= 1u8 << bit;
            }
        }
    }

    dib.extend_from_slice(&and_mask);

    IconImage {
        width: if size >= 256 { 0 } else { size as u8 },
        height: if size >= 256 { 0 } else { size as u8 },
        color_count: 0,
        planes: 1,
        bit_count: 32,
        data: dib,
    }
}

// ============================================================================
// 2. STANDART .ICO OKUYUCU VE YAZICI
// ============================================================================

fn build_ico_file(images: &[IconImage]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());

    let mut offset = 6u32 + (images.len() as u32) * 16;
    for img in images {
        out.push(img.width);
        out.push(img.height);
        out.push(img.color_count);
        out.push(0);
        out.extend_from_slice(&img.planes.to_le_bytes());
        out.extend_from_slice(&img.bit_count.to_le_bytes());
        out.extend_from_slice(&(img.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += img.data.len() as u32;
    }

    for img in images {
        out.extend_from_slice(&img.data);
    }
    out
}

fn parse_ico(bytes: &[u8]) -> Result<Vec<IconImage>, &'static str> {
    if bytes.len() < 6 {
        return Err("Dosya cok kisa");
    }
    let kind = u16::from_le_bytes([bytes[2], bytes[3]]);
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if kind != 1 || count == 0 || bytes.len() < 6 + count * 16 {
        return Err("Gecersiz ICO basligi");
    }

    let mut images = Vec::with_capacity(count);
    for i in 0..count {
        let base = 6 + i * 16;
        let width = bytes[base];
        let height = bytes[base + 1];
        let color_count = bytes[base + 2];
        let planes = u16::from_le_bytes([bytes[base + 4], bytes[base + 5]]).max(1);
        let bit_count = u16::from_le_bytes([bytes[base + 6], bytes[base + 7]]);
        let size = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]) as usize;

        if offset + size > bytes.len() {
            return Err("Bozuk ICO veri siniri");
        }
        images.push(IconImage {
            width,
            height,
            color_count,
            planes,
            bit_count: if bit_count == 0 { 32 } else { bit_count },
            data: bytes[offset..offset + size].to_vec(),
        });
    }
    Ok(images)
}

// ============================================================================
// 3. SIFIRDAN WINDOWS x86_64 COFF .rsrc NESNE URETICI (WINDRES GEREKTIRMEZ)
// ============================================================================

fn write_res_dir_header(buf: &mut Vec<u8>, id_entries: u16) {
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&id_entries.to_le_bytes());
}

fn write_res_dir_entry(buf: &mut Vec<u8>, id: u32, offset: u32, is_subdir: bool) {
    buf.extend_from_slice(&id.to_le_bytes());
    let off = if is_subdir {
        offset | 0x8000_0000
    } else {
        offset
    };
    buf.extend_from_slice(&off.to_le_bytes());
}

fn write_res_data_entry(buf: &mut Vec<u8>, payload_off: u32, payload_size: u32) {
    buf.extend_from_slice(&payload_off.to_le_bytes());
    buf.extend_from_slice(&payload_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // CodePage
    buf.extend_from_slice(&0u32.to_le_bytes()); // Reserved
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn build_x64_coff_rsrc(images: &[IconImage]) -> Vec<u8> {
    let n = images.len();

    // RT_GROUP_ICON payload (6 bayt baslik + her ikon icin 14 bayt)
    let mut group_payload = Vec::with_capacity(6 + n * 14);
    group_payload.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    group_payload.extend_from_slice(&1u16.to_le_bytes()); // idType (1 = Icon)
    group_payload.extend_from_slice(&(n as u16).to_le_bytes());
    for (i, img) in images.iter().enumerate() {
        group_payload.push(img.width);
        group_payload.push(img.height);
        group_payload.push(img.color_count);
        group_payload.push(0);
        group_payload.extend_from_slice(&img.planes.to_le_bytes());
        group_payload.extend_from_slice(&img.bit_count.to_le_bytes());
        group_payload.extend_from_slice(&(img.data.len() as u32).to_le_bytes());
        group_payload.extend_from_slice(&((i + 1) as u16).to_le_bytes()); // nID
    }

    // Dizin ofsetlerini hesapla
    let l2_icons_off = 32u32;
    let l2_group_off = l2_icons_off + 16 + (n as u32) * 8;
    let l3_start_off = l2_group_off + 24;
    let de_start_off = l3_start_off + ((n + 1) as u32) * 24;
    let payload_start_off = de_start_off + ((n + 1) as u32) * 16;

    // Payload ofsetlerini onceden hesapla
    let mut cur_pay = payload_start_off;
    let mut icon_pay_offs = Vec::with_capacity(n);
    for img in images {
        icon_pay_offs.push(cur_pay);
        cur_pay += img.data.len() as u32;
        cur_pay = (cur_pay + 3) & !3;
    }
    let group_pay_off = cur_pay;

    // .rsrc bolumunu olustur
    let mut rsrc = Vec::new();

    // Seviye 1 (Kok): RT_ICON (3) ve RT_GROUP_ICON (14)
    write_res_dir_header(&mut rsrc, 2);
    write_res_dir_entry(&mut rsrc, 3, l2_icons_off, true);
    write_res_dir_entry(&mut rsrc, 14, l2_group_off, true);

    // Seviye 2 (RT_ICON -> ID 1..=N)
    write_res_dir_header(&mut rsrc, n as u16);
    for i in 0..n {
        write_res_dir_entry(&mut rsrc, (i + 1) as u32, l3_start_off + (i as u32) * 24, true);
    }

    // Seviye 2 (RT_GROUP_ICON -> ID 1)
    write_res_dir_header(&mut rsrc, 1);
    write_res_dir_entry(&mut rsrc, 1, l3_start_off + (n as u32) * 24, true);

    // Seviye 3 (Dil: 0x0409)
    for i in 0..=n {
        write_res_dir_header(&mut rsrc, 1);
        write_res_dir_entry(&mut rsrc, 0x0409, de_start_off + (i as u32) * 16, false);
    }

    // Veri girisleri + relocation adresleri
    let mut reloc_vaddrs = Vec::with_capacity(n + 1);
    for (i, img) in images.iter().enumerate() {
        reloc_vaddrs.push(rsrc.len() as u32);
        write_res_data_entry(&mut rsrc, icon_pay_offs[i], img.data.len() as u32);
    }
    reloc_vaddrs.push(rsrc.len() as u32);
    write_res_data_entry(&mut rsrc, group_pay_off, group_payload.len() as u32);

    // Ham ikon ve grup verileri
    for img in images {
        rsrc.extend_from_slice(&img.data);
        pad4(&mut rsrc);
    }
    rsrc.extend_from_slice(&group_payload);
    pad4(&mut rsrc);

    // COFF Relocations (IMAGE_REL_AMD64_ADDR32NB = 3)
    let mut relocs = Vec::with_capacity(reloc_vaddrs.len() * 10);
    for vaddr in &reloc_vaddrs {
        relocs.extend_from_slice(&vaddr.to_le_bytes()); // VirtualAddress
        relocs.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex (.rsrc)
        relocs.extend_from_slice(&3u16.to_le_bytes()); // IMAGE_REL_AMD64_ADDR32NB
    }

    let raw_data_ptr = 60u32;
    let reloc_ptr = raw_data_ptr + rsrc.len() as u32;
    let sym_ptr = reloc_ptr + relocs.len() as u32;

    let mut obj = Vec::with_capacity((sym_ptr as usize) + 22);

    // COFF File Header (20 bayt)
    obj.extend_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    obj.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    obj.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    obj.extend_from_slice(&sym_ptr.to_le_bytes()); // PointerToSymbolTable
    obj.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    obj.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    obj.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section Header: .rsrc (40 bayt)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    obj.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    obj.extend_from_slice(&raw_data_ptr.to_le_bytes()); // PointerToRawData
    obj.extend_from_slice(&reloc_ptr.to_le_bytes()); // PointerToRelocations
    obj.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    obj.extend_from_slice(&(reloc_vaddrs.len() as u16).to_le_bytes()); // NumberOfRelocations
    obj.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    obj.extend_from_slice(&0x4030_0040u32.to_le_bytes()); // INITIALIZED_DATA | ALIGN_4 | MEM_READ

    // Bolum verisi + Relocations
    obj.extend_from_slice(&rsrc);
    obj.extend_from_slice(&relocs);

    // Symbol Table: tek static .rsrc sembolu (18 bayt)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes()); // Value
    obj.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber (1)
    obj.extend_from_slice(&0u16.to_le_bytes()); // Type
    obj.push(3u8); // IMAGE_SYM_CLASS_STATIC
    obj.push(0u8); // NumberOfAuxSymbols

    // Bos String Table (4 bayt)
    obj.extend_from_slice(&4u32.to_le_bytes());

    let _ = Path::new("");
    obj
}