#![allow(dead_code)]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// 1. BELLEK TEMIZLIGI VE SABIT ZAMANLI KARSILASTIRMA
// ============================================================================

/// Hassas anahtar verilerini RAM'den guvenli bicimde siler (derleyici optimize edemez).
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zamanlama saldirilarina (timing attack) karsi sabit zamanli esitlik kontrolu.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// 2. ISLETIM SISTEMI KRIPTOGRAFIK RASTGELE BAYT URETICI (CSPRNG)
// ============================================================================

#[cfg(target_os = "windows")]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Windows'ta dogrudan BCryptGenRandom (OS CSPRNG) kullanir; hata veya baska OS'ta
/// BLAKE3 tabanli yedek entropi havuzuna duser.
pub fn fill_random_bytes(dest: &mut [u8]) {
    #[cfg(target_os = "windows")]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        if dest.len() <= u32::MAX as usize {
            let status = unsafe {
                BCryptGenRandom(
                    ptr::null_mut(),
                    dest.as_mut_ptr(),
                    dest.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status == 0 {
                return;
            }
        }
    }

    let mut filled = 0;
    let mut counter: u64 = 0;
    while filled < dest.len() {
        let mut hasher = blake3::Hasher::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.update(&now.to_le_bytes());
        hasher.update(&std::process::id().to_le_bytes());
        hasher.update(&counter.to_le_bytes());

        for k in 0..4u64 {
            let mut rh = RandomState::new().build_hasher();
            rh.write_u64(counter.wrapping_add(k));
            hasher.update(&rh.finish().to_le_bytes());
        }

        let digest = hasher.finalize();
        let take = (dest.len() - filled).min(32);
        dest[filled..filled + take].copy_from_slice(&digest.as_bytes()[..take]);
        filled += take;
        counter = counter.wrapping_add(1);
    }
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut arr = [0u8; N];
    fill_random_bytes(&mut arr);
    arr
}

// ============================================================================
// 3. ARGON2ID + BLAKE3 ANAHTAR TURETME (UGR v5)
// ============================================================================

const DEFAULT_MASK_KEY_32: [u8; 32] = *b"UGR-v5-AutoMask-BLAKE3-Key-2026!";

pub struct ArchiveKeys {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl Drop for ArchiveKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.enc_key);
        zeroize_bytes(&mut self.mac_key);
    }
}

/// Parola varsa Argon2id (64 MiB, t=3, p=1), yoksa dahili anahtar + BLAKE3 ile
/// birbirinden bagimsiz sifreleme ve BLAKE3-MAC anahtarlari uretir.
pub fn derive_archive_keys(password: Option<&[u8]>, salt: &[u8; 16]) -> io::Result<ArchiveKeys> {
    let mut master = [0u8; 32];
    match password {
        Some(pw) if !pw.is_empty() => {
            let params = argon2::Params::new(65_536, 3, 1, Some(32))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("Argon2 params: {e}")))?;
            let a2 = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                params,
            );
            a2.hash_password_into(pw, salt, &mut master)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Argon2id hatasi: {e}")))?;
        }
        _ => {
            master = *blake3::keyed_hash(&DEFAULT_MASK_KEY_32, salt).as_bytes();
        }
    }

    let enc_key = *blake3::keyed_hash(&master, b"UGR-v5-CHACHA20-ENC-KEY").as_bytes();
    let mac_key = *blake3::keyed_hash(&master, b"UGR-v5-BLAKE3-MAC-KEY").as_bytes();
    zeroize_bytes(&mut master);

    Ok(ArchiveKeys { enc_key, mac_key })
}

// ============================================================================
// 4. CERCEVE BAZLI AEAD (CHACHA20 + BLAKE3-KEYED MAC)
// ============================================================================

#[inline]
pub fn derive_frame_nonce(base_nonce: &[u8; 12], frame_id: u64) -> [u8; 12] {
    let mut out = *base_nonce;
    let id_bytes = frame_id.to_le_bytes();
    for i in 0..8 {
        out[4 + i] ^= id_bytes[i];
    }
    out
}

pub fn compute_frame_mac(
    mac_key: &[u8; 32],
    frame_id: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mac_key);
    h.update(&frame_id.to_le_bytes());
    h.update(&(aad.len() as u64).to_le_bytes());
    h.update(aad);
    h.update(&(ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

pub fn seal_frame_in_place(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    base_nonce: &[u8; 12],
    frame_id: u64,
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 32] {
    let nonce = derive_frame_nonce(base_nonce, frame_id);
    ChaCha20Stream::new(enc_key, &nonce, 1).apply_keystream(buf);
    compute_frame_mac(mac_key, frame_id, aad, buf)
}

pub fn open_frame_in_place(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    base_nonce: &[u8; 12],
    frame_id: u64,
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; 32],
) -> io::Result<()> {
    let actual_tag = compute_frame_mac(mac_key, frame_id, aad, buf);
    if !ct_eq(&actual_tag, expected_tag) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parola hatali veya arsiv cercevesi bozulmus/degistirilmis (BLAKE3-MAC reddi).",
        ));
    }
    let nonce = derive_frame_nonce(base_nonce, frame_id);
    ChaCha20Stream::new(enc_key, &nonce, 1).apply_keystream(buf);
    Ok(())
}

// ============================================================================
// 5. AKISLI CHACHA20 SIFRELEME MOTORU (RFC 8439)
// ============================================================================

pub struct ChaCha20Stream {
    state: [u32; 16],
    keystream: [u8; 64],
    ks_pos: usize,
}

impl ChaCha20Stream {
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32) -> Self {
        let mut state = [0u32; 16];
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;

        for i in 0..8 {
            state[4 + i] = u32::from_le_bytes([
                key[i * 4],
                key[i * 4 + 1],
                key[i * 4 + 2],
                key[i * 4 + 3],
            ]);
        }

        state[12] = initial_counter;

        for i in 0..3 {
            state[13 + i] = u32::from_le_bytes([
                nonce[i * 4],
                nonce[i * 4 + 1],
                nonce[i * 4 + 2],
                nonce[i * 4 + 3],
            ]);
        }

        Self {
            state,
            keystream: [0u8; 64],
            ks_pos: 64,
        }
    }

    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
    }

    fn generate_block(&mut self) {
        let mut w = self.state;
        for _ in 0..10 {
            Self::quarter_round(&mut w, 0, 4, 8, 12);
            Self::quarter_round(&mut w, 1, 5, 9, 13);
            Self::quarter_round(&mut w, 2, 6, 10, 14);
            Self::quarter_round(&mut w, 3, 7, 11, 15);
            Self::quarter_round(&mut w, 0, 5, 10, 15);
            Self::quarter_round(&mut w, 1, 6, 11, 12);
            Self::quarter_round(&mut w, 2, 7, 8, 13);
            Self::quarter_round(&mut w, 3, 4, 9, 14);
        }

        for i in 0..16 {
            let bytes = w[i].wrapping_add(self.state[i]).to_le_bytes();
            self.keystream[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }

        self.state[12] = self.state[12].wrapping_add(1);
        self.ks_pos = 0;
    }

    /// Herhangi bir boyuttaki veri parcasini yerinde (in-place) sifreler veya cozer.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        let mut offset = 0;
        while offset < data.len() {
            if self.ks_pos == 64 {
                self.generate_block();
            }
            let avail = 64 - self.ks_pos;
            let take = avail.min(data.len() - offset);
            for i in 0..take {
                data[offset + i] ^= self.keystream[self.ks_pos + i];
            }
            self.ks_pos += take;
            offset += take;
        }
    }
}

impl Drop for ChaCha20Stream {
    fn drop(&mut self) {
        zeroize_u32(&mut self.state);
        zeroize_bytes(&mut self.keystream);
    }
}

// ============================================================================
// 6. DOGRULAMA TESTLERI (cargo test)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_and_automask_keys() {
        let salt1: [u8; 16] = [1; 16];
        let salt2: [u8; 16] = [2; 16];

        let k1 = derive_archive_keys(Some(b"GizliParola!"), &salt1).unwrap();
        let k1_again = derive_archive_keys(Some(b"GizliParola!"), &salt1).unwrap();
        let k_wrong = derive_archive_keys(Some(b"YanlisParola"), &salt1).unwrap();
        let k_diff_salt = derive_archive_keys(Some(b"GizliParola!"), &salt2).unwrap();
        let k_auto = derive_archive_keys(None, &salt1).unwrap();

        assert_eq!(k1.enc_key, k1_again.enc_key);
        assert_eq!(k1.mac_key, k1_again.mac_key);
        assert_ne!(k1.enc_key, k1.mac_key);
        assert_ne!(k1.enc_key, k_wrong.enc_key);
        assert_ne!(k1.enc_key, k_diff_salt.enc_key);
        assert_ne!(k1.enc_key, k_auto.enc_key);
    }

    #[test]
    fn test_aead_seal_open_and_tamper_rejection() {
        let salt: [u8; 16] = random_array();
        let base_nonce: [u8; 12] = random_array();
        let keys = derive_archive_keys(Some(b"Test123"), &salt).unwrap();

        let plain = b"UGR v5 AEAD cerceve testi".to_vec();
        let aad = b"UGR!5header";
        let mut buf = plain.clone();

        let tag = seal_frame_in_place(&keys.enc_key, &keys.mac_key, &base_nonce, 42, aad, &mut buf);
        assert_ne!(buf, plain);

        // Yanlis frame_id / AAD / bozulmus bayt reddedilmeli
        let mut wrong_frame = buf.clone();
        assert!(open_frame_in_place(&keys.enc_key, &keys.mac_key, &base_nonce, 43, aad, &mut wrong_frame, &tag).is_err());

        let mut tampered = buf.clone();
        tampered[0] ^= 0x01;
        assert!(open_frame_in_place(&keys.enc_key, &keys.mac_key, &base_nonce, 42, aad, &mut tampered, &tag).is_err());

        // Dogru dogrulama ve cozme
        open_frame_in_place(&keys.enc_key, &keys.mac_key, &base_nonce, 42, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn test_chacha20_streaming_matches_bulk() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let original: Vec<u8> = (0..500u16).map(|i| (i & 0xFF) as u8).collect();

        let mut bulk = original.clone();
        ChaCha20Stream::new(&key, &nonce, 1).apply_keystream(&mut bulk);
        assert_ne!(bulk, original);

        let mut chunked = original.clone();
        let mut enc = ChaCha20Stream::new(&key, &nonce, 1);
        for slice in chunked.chunks_mut(17) {
            enc.apply_keystream(slice);
        }
        assert_eq!(bulk, chunked);

        let mut dec = ChaCha20Stream::new(&key, &nonce, 1);
        for slice in chunked.chunks_mut(31) {
            dec.apply_keystream(slice);
        }
        assert_eq!(chunked, original);
    }

    #[test]
    fn test_random_bytes_differ() {
        let a: [u8; 16] = random_array();
        let b: [u8; 16] = random_array();
        assert_ne!(a, b);
    }
}
