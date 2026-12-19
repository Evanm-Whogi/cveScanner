use serde_json::Value;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

pub const HOUR: Duration = Duration::from_secs(3600);
pub const FOREVER: Duration = Duration::from_secs(u64::MAX / 4);

/// JSON file cache in ~/.cache/cvescan, one file per key.
pub struct Cache {
    pub dir: PathBuf,
    pub offline: bool,
}

impl Cache {
    pub fn new(offline: bool) -> Cache {
        let dir = dirs::cache_dir().unwrap_or_else(std::env::temp_dir).join("cvescan");
        let _ = std::fs::create_dir_all(&dir);
        Cache { dir, offline }
    }

    fn path(&self, key: &str) -> PathBuf {
        // FNV-1a: stable across runs and Rust versions, unlike DefaultHasher.
        let h = key.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
        self.dir.join(format!("{h:016x}.json"))
    }

    /// Cached value if younger than ttl (any age when offline).
    pub fn get(&self, key: &str, ttl: Duration) -> Option<Value> {
        let p = self.path(key);
        let age = std::fs::metadata(&p).ok()?.modified().ok()?;
        let fresh = SystemTime::now().duration_since(age).map(|a| a < ttl).unwrap_or(true);
        if !fresh && !self.offline {
            return None;
        }
        serde_json::from_slice(&std::fs::read(p).ok()?).ok()
    }

    pub fn put(&self, key: &str, v: &Value) {
        let _ = std::fs::write(self.path(key), v.to_string());
    }

    /// Cached value, or fetch and store it. Offline with nothing cached is an error.
    pub fn fetch(&self, key: &str, ttl: Duration, f: impl FnOnce() -> anyhow::Result<Value>) -> anyhow::Result<Value> {
        if let Some(v) = self.get(key, ttl) {
            return Ok(v);
        }
        if self.offline {
            anyhow::bail!("offline and not cached: {key}");
        }
        let v = f()?;
        self.put(key, &v);
        Ok(v)
    }
}
