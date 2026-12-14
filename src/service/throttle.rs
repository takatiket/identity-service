//! Pembatas percobaan tebak password (plan I-C7), disimpan di memori proses.
//!
//! Batasan yang diterima di MVP: hitungan hilang saat restart dan tidak dibagi
//! antar-instance. Bila identity dijalankan lebih dari satu instance, pindahkan
//! ke Redis.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

/// Jendela hitung, dimulai dari percobaan pertama.
pub const WINDOW_SECS: i64 = 15 * 60;
/// Batas per (email, IP): menahan tebak password dari satu sumber tanpa
/// mengunci pemilik akun yang login dari tempat lain.
pub const MAX_PER_EMAIL_AND_IP: u32 = 5;
/// Batas per email dari semua IP: menahan serangan terdistribusi, dan menjadi
/// penahan bila IP klien dipalsukan.
pub const MAX_PER_EMAIL: u32 = 50;
/// Batas salah password lama saat ganti password, per akun.
pub const MAX_PASSWORD_CHANGE: u32 = 5;

/// Plafon jumlah kunci agar email acak tidak bisa menghabiskan memori.
const MAX_KEYS: usize = 100_000;

struct Window {
    count: u32,
    started_at: i64,
}

pub struct Throttle {
    windows: Mutex<HashMap<String, Window>>,
    max_keys: usize,
}

impl Default for Throttle {
    fn default() -> Self {
        Throttle::with_capacity(MAX_KEYS)
    }
}

impl Throttle {
    fn with_capacity(max_keys: usize) -> Self {
        Throttle {
            windows: Mutex::new(HashMap::new()),
            max_keys,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Window>> {
        // Isinya hanya penghitung; poisoned tidak membuat datanya berbahaya.
        self.windows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mencatat satu percobaan pada semua `rules` (kunci, batas) sekaligus.
    ///
    /// Dihitung SEBELUM password diverifikasi, jadi permintaan paralel tidak bisa
    /// menyelinap melewati batas. Bila salah satu kunci sudah penuh, tidak ada
    /// yang dicatat dan dikembalikan sisa detik sampai boleh mencoba lagi.
    pub fn acquire(&self, rules: &[(&str, u32)], now: i64) -> Result<(), u64> {
        let mut windows = self.lock();

        let retry_after = rules
            .iter()
            .filter_map(|(key, max)| {
                let w = windows.get(*key)?;
                let left = w.started_at + WINDOW_SECS - now;
                (left > 0 && w.count >= *max).then_some(left as u64)
            })
            .max();
        if let Some(secs) = retry_after {
            return Err(secs);
        }

        if windows.len() + rules.len() > self.max_keys {
            evict(&mut windows, self.max_keys, now);
        }
        for (key, _) in rules {
            let w = windows.entry((*key).to_string()).or_insert(Window {
                count: 0,
                started_at: now,
            });
            if now - w.started_at >= WINDOW_SECS {
                *w = Window {
                    count: 0,
                    started_at: now,
                };
            }
            w.count += 1;
        }
        Ok(())
    }

    /// Menghapus hitungan sebuah kunci (password benar dari sumber itu).
    pub fn clear(&self, key: &str) {
        self.lock().remove(key);
    }

    /// Membatalkan satu percobaan yang ternyata berhasil.
    pub fn release(&self, key: &str) {
        if let Some(w) = self.lock().get_mut(key) {
            w.count = w.count.saturating_sub(1);
        }
    }
}

/// Buang yang kedaluwarsa; bila masih penuh, buang sepersepuluh yang tertua.
fn evict(windows: &mut HashMap<String, Window>, max_keys: usize, now: i64) {
    windows.retain(|_, w| now - w.started_at < WINDOW_SECS);
    if windows.len() + 2 <= max_keys {
        return;
    }
    let mut ages: Vec<(i64, String)> = windows
        .iter()
        .map(|(k, w)| (w.started_at, k.clone()))
        .collect();
    ages.sort_unstable();
    for (_, key) in ages.into_iter().take((max_keys / 10).max(2)) {
        windows.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn penuh_ditolak_lalu_terbuka_setelah_jendela_lewat() {
        let t = Throttle::default();
        for _ in 0..3 {
            t.acquire(&[("a", 3)], 100).unwrap();
        }
        assert_eq!(t.acquire(&[("a", 3)], 160), Err((WINDOW_SECS - 60) as u64));
        t.acquire(&[("a", 3)], 100 + WINDOW_SECS).unwrap();
    }

    #[test]
    fn ditolak_oleh_satu_kunci_tidak_menambah_kunci_lain() {
        let t = Throttle::default();
        t.acquire(&[("sempit", 1)], 0).unwrap();
        for _ in 0..10 {
            assert!(t.acquire(&[("sempit", 1), ("lebar", 2)], 0).is_err());
        }
        t.acquire(&[("lebar", 2)], 0).unwrap();
        t.acquire(&[("lebar", 2)], 0).unwrap();
    }

    #[test]
    fn clear_dan_release_mengembalikan_jatah() {
        let t = Throttle::default();
        t.acquire(&[("a", 1)], 0).unwrap();
        t.release("a");
        t.acquire(&[("a", 1)], 0).unwrap();
        t.clear("a");
        t.acquire(&[("a", 1)], 0).unwrap();
    }

    #[test]
    fn jumlah_kunci_dibatasi() {
        let t = Throttle::with_capacity(20);
        for i in 0..200 {
            t.acquire(&[(&format!("k{i}"), 5)], i).unwrap();
        }
        assert!(t.lock().len() <= 20);
    }
}
