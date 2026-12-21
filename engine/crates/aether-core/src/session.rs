use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub started_at_ms: u64,
    pub inbound: String,
    pub target: String,
    pub policy: String,
    pub rule: String,
    pub status: String,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct SessionInner {
    next_id: AtomicU64,
    active: AtomicU64,
    uplink: AtomicU64,
    downlink: AtomicU64,
    records: Mutex<VecDeque<ConnectionRecord>>,
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    inner: Arc<SessionInner>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(SessionInner {
                next_id: AtomicU64::new(1),
                ..SessionInner::default()
            }),
        }
    }
}

impl SessionStore {
    pub fn begin(&self, inbound: &str, target: &str, policy: &str, rule: &str) -> u64 {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        self.inner.active.fetch_add(1, Ordering::Relaxed);
        let record = ConnectionRecord {
            id,
            started_at_ms: now_ms(),
            inbound: inbound.into(),
            target: target.into(),
            policy: policy.into(),
            rule: rule.into(),
            status: "active".into(),
            uplink_bytes: 0,
            downlink_bytes: 0,
            error: None,
        };
        if let Ok(mut records) = self.inner.records.lock() {
            records.push_front(record);
            while records.len() > 500 {
                records.pop_back();
            }
        }
        id
    }

    pub fn finish(&self, id: u64, uplink: u64, downlink: u64, error: Option<String>) {
        self.inner.active.fetch_sub(1, Ordering::Relaxed);
        self.inner.uplink.fetch_add(uplink, Ordering::Relaxed);
        self.inner.downlink.fetch_add(downlink, Ordering::Relaxed);
        if let Ok(mut records) = self.inner.records.lock() {
            if let Some(record) = records.iter_mut().find(|item| item.id == id) {
                record.uplink_bytes = uplink;
                record.downlink_bytes = downlink;
                record.status = if error.is_some() { "failed" } else { "closed" }.into();
                record.error = error;
            }
        }
    }

    pub async fn snapshot(&self) -> SessionSnapshot {
        let records = self
            .inner
            .records
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default();
        SessionSnapshot {
            active: self.inner.active.load(Ordering::Relaxed),
            uplink_bytes: self.inner.uplink.load(Ordering::Relaxed),
            downlink_bytes: self.inner.downlink.load(Ordering::Relaxed),
            records,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub active: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub records: Vec<ConnectionRecord>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
