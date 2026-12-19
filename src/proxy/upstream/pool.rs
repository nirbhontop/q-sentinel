use std::time::{Duration, Instant};

use axum::body::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1;

pub(in crate::proxy) struct PooledConn {
    pub(in crate::proxy) sender: http1::SendRequest<Full<Bytes>>,
    pub(in crate::proxy) negotiated_group: String,
    pub(in crate::proxy) last_used: Instant,
    pub(in crate::proxy) task: tokio::task::JoinHandle<()>,
}
impl Drop for PooledConn {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// Bounded idle pool for one upstream authority + policy digest.
pub(in crate::proxy) struct UpstreamPool {
    key: String,
    max_idle: usize,
    idle_timeout: Duration,
    idle: std::sync::Mutex<std::collections::VecDeque<PooledConn>>,
}
impl UpstreamPool {
    pub(in crate::proxy) fn new(key: String, max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            key,
            max_idle,
            idle_timeout,
            idle: std::sync::Mutex::new(std::collections::VecDeque::new()),
        }
    }

    pub(in crate::proxy) fn key(&self) -> &str {
        &self.key
    }

    pub(in crate::proxy) fn acquire(&self) -> Option<PooledConn> {
        let mut idle = self.idle.lock().ok()?;
        let now = Instant::now();
        while let Some(conn) = idle.pop_front() {
            let fresh = now.saturating_duration_since(conn.last_used) <= self.idle_timeout;
            if fresh && !conn.sender.is_closed() {
                return Some(conn);
            }
        }
        None
    }

    pub(in crate::proxy) fn release(&self, mut conn: PooledConn) {
        if self.max_idle == 0 || conn.sender.is_closed() {
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let now = Instant::now();
        while let Some(front) = idle.front() {
            if now.saturating_duration_since(front.last_used) > self.idle_timeout {
                idle.pop_front();
            } else {
                break;
            }
        }
        if idle.len() >= self.max_idle {
            idle.pop_front();
        }
        conn.last_used = now;
        idle.push_back(conn);
    }
}
