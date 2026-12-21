use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct CacheRecord<T> {
    pub value: T,
    pub created_at: Instant,
    pub ttl_seconds: Option<u64>,
    pub version: u32,
}

impl<T> CacheRecord<T> {
    pub fn expires_at(&self) -> Option<Instant> {
        self.ttl_seconds
            .and_then(|ttl| self.created_at.checked_add(Duration::from_secs(ttl)))
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        self.expires_at().is_some_and(|expiry| expiry <= now)
    }

    pub fn ttl_remaining_secs(&self, now: Instant) -> Option<u64> {
        self.expires_at()
            .and_then(|expiry| expiry.checked_duration_since(now).map(|v| v.as_secs()))
    }
}

#[derive(Debug, Clone)]
pub struct CacheKey {
    pub provider: String,
    pub family: String,
    pub version: String,
    pub target: String,
    pub query_type: String,
}

impl CacheKey {
    pub fn to_key(&self) -> String {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.provider.hash(&mut hasher);
        self.family.hash(&mut hasher);
        self.version.hash(&mut hasher);
        self.target.hash(&mut hasher);
        self.query_type.hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    }
}

#[derive(Debug, Clone)]
pub struct TtlCache<T: Clone + Send + Sync + 'static> {
    inner: Arc<RwLock<HashMap<String, CacheRecord<T>>>>,
    pub default_ttl: Duration,
    pub max_size: usize,
}

impl<T: Clone + Send + Sync + 'static> TtlCache<T> {
    pub fn new(default_ttl: Duration, max_size: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            default_ttl,
            max_size,
        }
    }

    pub async fn get(&self, key: &str) -> Option<(T, Option<u64>)> {
        let now = Instant::now();
        let mut map = self.inner.write().await;
        match map.get(key) {
            Some(record) if !record.is_expired(now) => {
                let remaining = record.ttl_remaining_secs(now);
                Some((record.value.clone(), remaining))
            }
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    pub async fn put(&self, key: String, value: T, ttl: Option<u64>, version: u32) {
        let ttl = ttl.unwrap_or(self.default_ttl.as_secs());
        let record = CacheRecord {
            value,
            created_at: Instant::now(),
            ttl_seconds: Some(ttl),
            version,
        };

        let mut map = self.inner.write().await;
        if map.len() >= self.max_size && !map.contains_key(&key) {
            if let Some(evicted_key) = map.keys().next().cloned() {
                map.remove(&evicted_key);
            }
        }
        map.insert(key, record);
    }

    pub async fn evict_expired(&self) {
        let now = Instant::now();
        let mut map = self.inner.write().await;
        map.retain(|_, record| !record.is_expired(now));
    }

    pub async fn clear(&self) {
        let mut map = self.inner.write().await;
        map.clear();
    }
}
