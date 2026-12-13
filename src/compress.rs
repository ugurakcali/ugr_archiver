#![allow(dead_code)]

use std::io::{self, Read, Write};

// ============================================================================
// 1. SABITLER VE SIKISTIRMA SEVIYELERI (UGR v5 SAF MODERN MOTORLAR)
// ============================================================================

const BLOCK_MODE_RAW: u8 = 0x00;
const BLOCK_MODE_ZSTD: u8 = 0x01;      // Saf Rust Zstandard 1.6 (Fast / Normal)
const BLOCK_MODE_LZMA2: u8 = 0x02;     // Saf Rust LZMA2 (Max Genel / 8 MiB sozluk)
const BLOCK_MODE_LZMA2_BCJ: u8 = 0x03; // Saf Rust x86/x64 BCJ + LZMA2 (Max EXE/DLL)
const BLOCK_MODE_PPMD8: u8 = 0x04;     // Saf Rust PPMd8 (Max Metin/Kod/IFC/JSON)

const MAX_ALLOWED_DICT: u32 = 16 * 1024 * 1024;
const MAX_ALLOWED_PPMD_MEM: u32 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionLevel {
    Store = 0,
    Fast = 1,
    Normal = 2,
    Max = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockHint {
    General,
    Text,
    Executable,
    AlreadyCompressed,
}

// ============================================================================
// 2. MOTOR SARICILAR (ZSTD 1.6, PPMD8, LZMA2 + x86 BCJ)
// ============================================================================

fn make_raw_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + input.len());
    out.push(BLOCK_MODE_RAW);
    out.extend_from_slice(input);
    out
}

fn compress_zstd_block(input: &[u8], level: i32) -> io::Result<Vec<u8>> {
    let lvl = mzstd::Level::try_from(level)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    let mut encoder = mzstd::Compressor::new(mzstd::EncoderConfig::default().with_level(lvl))
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
    let encoded = encoder
        .compress(input)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
    let mut out = Vec::with_capacity(1 + encoded.len());
    out.push(BLOCK_MODE_ZSTD);
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn compress_ppmd8_block(input: &[u8]) -> io::Result<Vec<u8>> {
    let order: u32 = 8;
    let mem_size = (input.len() as u32)
        .saturating_mul(2)
        .next_power_of_two()
        .clamp(ppmd_rust::PPMD8_MIN_MEM_SIZE.max(256 * 1024), 16 * 1024 * 1024);

    let mut out = Vec::with_capacity((input.len() / 2).max(64) + 6);
    out.push(BLOCK_MODE_PPMD8);
    out.push(order as u8);
    out.extend_from_slice(&mem_size.to_le_bytes());

    let mut enc = ppmd_rust::Ppmd8Encoder::new(
        out,
        order,
        mem_size,
        ppmd_rust::RestoreMethod::Restart,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
    enc.write_all(input)?;
    enc.finish(false)
}

fn compress_lzma2_block(input: &[u8], preset: u32, use_bcj: bool) -> io::Result<Vec<u8>> {
    let dict_size = (input.len() as u32)
        .next_power_of_two()
        .clamp(64 * 1024, 8 * 1024 * 1024);
    let mut opts = lzma_rust2::Lzma2Options::with_preset(preset);
    opts.lzma_options.dict_size = dict_size;

    let mut out = Vec::with_capacity((input.len() / 2).max(64) + 5);
    out.push(if use_bcj {
        BLOCK_MODE_LZMA2_BCJ
    } else {
        BLOCK_MODE_LZMA2
    });
    out.extend_from_slice(&dict_size.to_le_bytes());

    let lz = lzma_rust2::Lzma2Writer::new(out, opts);
    let finished = if use_bcj {
        let mut bcj = lzma_rust2::filter::bcj::BcjWriter::new_x86(lz, 0);
        bcj.write_all(input)?;
        let lz_inner = bcj.finish()?;
        lz_inner.finish()?
    } else {
        let mut lz = lz;
        lz.write_all(input)?;
        lz.finish()?
    };
    Ok(finished)
}

// ============================================================================
// 3. GENEL SIKISTIRMA VE COZME API
// ============================================================================

/// Tek bir veri blogunu icerik ipucuyla sikistirir:
/// - Store:  sifir sikistirma (RAW)
/// - Fast:   Zstd 1.6 seviye 3
/// - Normal: Zstd 1.6 seviye 9
/// - Max:    Metinde PPMd8 vs LZMA2 yarisi; binary/EXE'de LZMA2 + x86 BCJ
/// Sikismayan veride otomatik olarak +1 bayt ek yukle RAW dondurur.
pub fn compress_block_with_hint(input: &[u8], level: CompressionLevel, hint: BlockHint) -> Vec<u8> {
    if input.is_empty() || level == CompressionLevel::Store {
        return make_raw_block(input);
    }

    if hint == BlockHint::AlreadyCompressed && level != CompressionLevel::Max {
        return make_raw_block(input);
    }

    let candidate = match level {
        CompressionLevel::Store => return make_raw_block(input),
        CompressionLevel::Fast => compress_zstd_block(input, 3),
        CompressionLevel::Normal => compress_zstd_block(input, 9),
        CompressionLevel::Max => {
            if hint == BlockHint::Text {
                match (compress_ppmd8_block(input), compress_lzma2_block(input, 5, false)) {
                    (Ok(p), Ok(l)) => Ok(if p.len() <= l.len() { p } else { l }),
                    (Ok(p), Err(_)) => Ok(p),
                    (Err(_), l) => l,
                }
            } else {
                let use_bcj = hint == BlockHint::Executable
                    || (input.len() >= 64 && input[0] == b'M' && input[1] == b'Z');
                compress_lzma2_block(input, 5, use_bcj)
            }
        }
    };

    match candidate {
        Ok(out) if out.len() < input.len() + 1 => out,
        _ => make_raw_block(input),
    }
}

pub fn compress_block(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    compress_block_with_hint(input, level, BlockHint::General)
}

pub fn decompress_block(compressed: &[u8], expected_size: usize) -> io::Result<Vec<u8>> {
    if compressed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Bos sikistirilmis blok",
        ));
    }

    match compressed[0] {
        BLOCK_MODE_RAW => {
            let payload = &compressed[1..];
            if payload.len() != expected_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Ham blok boyutu baslikla uyusmuyor",
                ));
            }
            Ok(payload.to_vec())
        }
        BLOCK_MODE_ZSTD => {
            let mut out = vec![0u8; expected_size];
            let mut dec = mzstd::Decompressor::default();
            let written = dec
                .decompress_to_slice(&compressed[1..], &mut out)
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("Zstd cozum hatasi: {e:?}"))
                })?;
            if written != expected_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Zstd blok boyutu uyusmuyor",
                ));
            }
            Ok(out)
        }
        BLOCK_MODE_LZMA2 | BLOCK_MODE_LZMA2_BCJ => {
            if compressed.len() < 5 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Eksik LZMA2 blok basligi",
                ));
            }
            let dict_size = u32::from_le_bytes([
                compressed[1],
                compressed[2],
                compressed[3],
                compressed[4],
            ]);
            if dict_size == 0 || dict_size > MAX_ALLOWED_DICT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Gecersiz LZMA2 sozluk boyutu",
                ));
            }
            let payload = &compressed[5..];
            let mut out = Vec::with_capacity(expected_size);
            if compressed[0] == BLOCK_MODE_LZMA2_BCJ {
                let lz = lzma_rust2::Lzma2Reader::new(payload, dict_size, None);
                let bcj = lzma_rust2::filter::bcj::BcjReader::new_x86(lz, 0);
                bcj.take((expected_size + 1) as u64).read_to_end(&mut out)?;
            } else {
                let lz = lzma_rust2::Lzma2Reader::new(payload, dict_size, None);
                lz.take((expected_size + 1) as u64).read_to_end(&mut out)?;
            }
            if out.len() != expected_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LZMA2 blok boyutu uyusmuyor",
                ));
            }
            Ok(out)
        }
        BLOCK_MODE_PPMD8 => {
            if compressed.len() < 6 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Eksik PPMd8 blok basligi",
                ));
            }
            let order = compressed[1] as u32;
            let mem_size = u32::from_le_bytes([
                compressed[2],
                compressed[3],
                compressed[4],
                compressed[5],
            ]);
            if !(ppmd_rust::PPMD8_MIN_ORDER..=ppmd_rust::PPMD8_MAX_ORDER).contains(&order)
                || !(ppmd_rust::PPMD8_MIN_MEM_SIZE..=MAX_ALLOWED_PPMD_MEM).contains(&mem_size)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Gecersiz PPMd8 blok parametreleri",
                ));
            }
            let mut dec = ppmd_rust::Ppmd8Decoder::new(
                &compressed[6..],
                order,
                mem_size,
                ppmd_rust::RestoreMethod::Restart,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("PPMd8 cozum hatasi: {e:?}"),
                )
            })?;
            let mut out = vec![0u8; expected_size];
            dec.read_exact(&mut out)?;
            Ok(out)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bilinmeyen blok sikistirma modu",
        )),
    }
}

// ============================================================================
// 4. DOGRULAMA TESTLERI (cargo test)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_and_tiny_inputs() {
        for size in [0usize, 1, 2, 3, 7, 16, 64] {
            let data: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(37)).collect();
            for level in [
                CompressionLevel::Store,
                CompressionLevel::Fast,
                CompressionLevel::Normal,
                CompressionLevel::Max,
            ] {
                let comp = compress_block(&data, level);
                let dec = decompress_block(&comp, data.len()).unwrap();
                assert_eq!(dec, data);
            }
        }
    }

    #[test]
    fn test_structured_text_all_levels() {
        let text_sample = "ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('ViewDefinition'),'2;1');\n"
            .repeat(600)
            .into_bytes();

        for level in [
            CompressionLevel::Fast,
            CompressionLevel::Normal,
            CompressionLevel::Max,
        ] {
            let comp = compress_block_with_hint(&text_sample, level, BlockHint::Text);
            assert!(comp.len() < text_sample.len() / 5);
            let dec = decompress_block(&comp, text_sample.len()).unwrap();
            assert_eq!(dec, text_sample);
        }
    }

    #[test]
    fn test_executable_bcj_roundtrip() {
        // x86 E8 call yonergeleri iceren sahte PE/MZ ikilisi
        let mut fake_exe = vec![0u8; 64 * 1024];
        fake_exe[0] = b'M';
        fake_exe[1] = b'Z';
        for i in (128..fake_exe.len() - 5).step_by(19) {
            fake_exe[i] = 0xE8;
            let rel = (0x4000u32.wrapping_sub(i as u32)).to_le_bytes();
            fake_exe[i + 1..i + 5].copy_from_slice(&rel);
        }
        let comp = compress_block_with_hint(&fake_exe, CompressionLevel::Max, BlockHint::Executable);
        assert_eq!(comp[0], BLOCK_MODE_LZMA2_BCJ);
        assert_eq!(decompress_block(&comp, fake_exe.len()).unwrap(), fake_exe);
    }

    #[test]
    fn test_incompressible_data_no_bloat() {
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut random_data = vec![0u8; 65_536];
        for b in &mut random_data {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        for level in [
            CompressionLevel::Fast,
            CompressionLevel::Normal,
            CompressionLevel::Max,
        ] {
            let comp = compress_block(&random_data, level);
            assert_eq!(comp[0], BLOCK_MODE_RAW);
            assert_eq!(comp.len(), random_data.len() + 1);
            assert_eq!(decompress_block(&comp, random_data.len()).unwrap(), random_data);
        }
    }

    #[test]
    fn test_corrupted_input_fails_safely() {
        let bad_zstd = vec![BLOCK_MODE_ZSTD, 0xFF, 0xFF, 0xFF];
        assert!(decompress_block(&bad_zstd, 100).is_err());
        let bad_lzma = vec![BLOCK_MODE_LZMA2, 0xFF, 0xFF];
        assert!(decompress_block(&bad_lzma, 100).is_err());
        let bad_ppmd = vec![BLOCK_MODE_PPMD8, 99, 0, 0, 0, 0];
        assert!(decompress_block(&bad_ppmd, 100).is_err());
    }
}
