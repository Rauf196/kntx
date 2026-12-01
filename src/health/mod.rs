use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::balancer::ring::Ring;
use crate::config::KeepaliveConfig;
use crate::proxy::l7::keepalive::KeepaliveCache;
use crate::util::{CacheLinePadded, intern_label, monotonic_millis};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed = 0,
    Open = 1,
    HalfOpen = 2,
}

impl CircuitState {
    /// wire name for `/pools` and the panel. the `kntx_circuit_breaker_state` gauge
    /// keeps the numeric encoding; a scrape and a JSON dump want different shapes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Closed,
            1 => Self::Open,
            2 => Self::HalfOpen,
            _ => Self::Closed,
        }
    }
}

pub struct BackendState {
    address: SocketAddr,
    pool_name: Arc<str>,
    pub(crate) circuit: AtomicU8,
    pub(crate) consecutive_failures: AtomicU32,
    pub(crate) open_since: AtomicU64,
    pub keepalive: KeepaliveCache,
    pub total_count: CacheLinePadded<AtomicU64>,
    /// in-flight work dispatched here: L4 connections and L7 requests alike.
    /// distinct from `total_count`, which counts open sockets and so includes
    /// idle cached ones - those are not load. read by `LeastConn`.
    active: CacheLinePadded<AtomicU64>,
    /// relative share under the weighted strategy, defaulting to 1 so that a
    /// pool with no weights configured degenerates to plain round-robin. lives
    /// here rather than in the balancer so a reload updates it through the
    /// existing by-address reconcile, which is what makes weight-0 drain live.
    weight: AtomicU32,
    /// metric labels interned once here, because `active` is emitted on every
    /// L4 connection and every L7 request - formatting them per emit would put
    /// two allocations on each side of the hot path for values that never change.
    pool_label: &'static str,
    backend_label: &'static str,
}

impl BackendState {
    pub fn new(
        address: SocketAddr,
        pool_name: Arc<str>,
        keepalive_cfg: KeepaliveConfig,
        weight: u32,
    ) -> Self {
        Self {
            pool_label: intern_label(&pool_name),
            backend_label: intern_label(&address.to_string()),
            address,
            pool_name,
            circuit: AtomicU8::new(CircuitState::Closed as u8),
            consecutive_failures: AtomicU32::new(0),
            open_since: AtomicU64::new(0),
            keepalive: KeepaliveCache::new(keepalive_cfg),
            total_count: CacheLinePadded(AtomicU64::new(0)),
            active: CacheLinePadded(AtomicU64::new(0)),
            weight: AtomicU32::new(weight),
        }
    }

    pub fn active_count(&self) -> u64 {
        self.active.0.load(Ordering::Relaxed)
    }

    pub fn weight(&self) -> u32 {
        self.weight.load(Ordering::Relaxed)
    }

    pub fn set_weight(&self, weight: u32) {
        self.weight.store(weight, Ordering::Relaxed);
        metrics::gauge!(
            "kntx_backend_weight",
            "pool" => self.pool_label,
            "backend" => self.backend_label,
        )
        .set(weight as f64);
    }

    /// claim an in-flight slot. the returned guard decrements on drop, so error
    /// paths and cancellations cannot strand the count.
    pub fn track_active(self: &Arc<Self>) -> ActiveGuard {
        self.active.0.fetch_add(1, Ordering::Relaxed);
        metrics::gauge!(
            "kntx_backend_active",
            "pool" => self.pool_label,
            "backend" => self.backend_label,
        )
        .increment(1.0);
        ActiveGuard {
            state: Arc::clone(self),
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn pool_name(&self) -> &Arc<str> {
        &self.pool_name
    }

    pub fn circuit_state(&self) -> CircuitState {
        CircuitState::from_u8(self.circuit.load(Ordering::Acquire))
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    /// check if this backend can accept traffic.
    /// for Open circuits past recovery timeout, attempts CAS to HalfOpen.
    /// only one caller wins the CAS - that connection is the probe.
    pub fn is_available(&self, recovery_timeout: Duration) -> bool {
        match self.circuit_state() {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => false,
            CircuitState::Open => {
                self.may_be_available(recovery_timeout)
                    && self
                        .circuit
                        .compare_exchange(
                            CircuitState::Open as u8,
                            CircuitState::HalfOpen as u8,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
            }
        }
    }

    /// `is_available` without the probe CAS, for ranking candidates before
    /// committing to one. an expired Open counts, so it can still win its probe.
    pub fn may_be_available(&self, recovery_timeout: Duration) -> bool {
        match self.circuit_state() {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => false,
            CircuitState::Open => {
                monotonic_millis().saturating_sub(self.open_since.load(Ordering::Relaxed))
                    >= recovery_timeout.as_millis() as u64
            }
        }
    }

    /// true when total active+idle conns to this backend has reached max_total.
    /// observability query only - NOT consulted by RoundRobin (saturation is enforced at checkout).
    pub fn is_saturated(&self) -> bool {
        match self.keepalive.max_total {
            None => false,
            Some(cap) => self.total_count.0.load(Ordering::Acquire) >= cap.get() as u64,
        }
    }

    /// pop and drop stale idle conns from this backend's cache, decrementing total_count per drop.
    pub fn sweep_stale_keepalive(&self) {
        let dropped = self.keepalive.sweep_stale(self.keepalive.idle_conn_ttl);
        if dropped > 0 {
            self.total_count
                .0
                .fetch_sub(dropped as u64, Ordering::Release);
            for _ in 0..dropped {
                metrics::gauge!(
                    "kntx_backend_pool_size",
                    "pool" => self.pool_name.to_string(),
                    "backend" => self.address.to_string(),
                )
                .decrement(1.0);
            }
        }
    }
}

/// holds an in-flight slot on a backend for as long as it lives.
pub struct ActiveGuard {
    state: Arc<BackendState>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.state.active.0.fetch_sub(1, Ordering::Relaxed);
        metrics::gauge!(
            "kntx_backend_active",
            "pool" => self.state.pool_label,
            "backend" => self.state.backend_label,
        )
        .decrement(1.0);
    }
}

/// outcome of a pool membership reconcile - which addresses joined and left.
/// the reload manager uses this to log the change and seed/clear per-backend metrics.
pub struct BackendReconcile {
    pub added: Vec<SocketAddr>,
    pub removed: Vec<SocketAddr>,
}

/// one published backend set. the ring indexes into `list`, so the two are only
/// ever swapped together.
pub struct Backends {
    list: Vec<Arc<BackendState>>,
    ring: Option<Ring>,
}

pub struct BackendPool {
    pool_name: Arc<str>,
    // backend set swaps atomically on reload; readers (RR selection, health probe,
    // sweeper) load one coherent snapshot per call. surviving addresses keep their
    // Arc<BackendState> so circuit + keepalive cache + counters ride the reload.
    backends: ArcSwap<Backends>,
    hashed: bool,
    // health tuning is reloadable, so these are atomic: a reload stores new values
    // that in-flight selections pick up on their next read.
    failure_threshold: AtomicU32,
    recovery_timeout_millis: AtomicU64,
    keepalive_cfg: KeepaliveConfig,
}

impl BackendPool {
    pub fn new(
        pool_name: Arc<str>,
        addrs: Vec<SocketAddr>,
        failure_threshold: u32,
        recovery_timeout: Duration,
        keepalive: KeepaliveConfig,
    ) -> Self {
        let backends: Vec<Arc<BackendState>> = addrs
            .into_iter()
            .map(|a| {
                Arc::new(BackendState::new(
                    a,
                    Arc::clone(&pool_name),
                    keepalive.clone(),
                    1,
                ))
            })
            .collect();
        Self {
            pool_name,
            backends: ArcSwap::from_pointee(Backends {
                list: backends,
                ring: None,
            }),
            hashed: false,
            failure_threshold: AtomicU32::new(failure_threshold),
            recovery_timeout_millis: AtomicU64::new(recovery_timeout.as_millis() as u64),
            keepalive_cfg: keepalive,
        }
    }

    /// swap the backend set to `new_addrs`, preserving each surviving address's
    /// BackendState (circuit, keepalive cache, counters) by identity. new addresses
    /// get a fresh state with the pool's keepalive config; removed addresses drop
    /// when the last in-flight holder releases, closing their idle keepalive conns.
    /// also stores the reloaded health thresholds. `weights` are applied before
    /// the store so a hash ring never goes out with a new backend's default weight.
    pub fn reconcile(
        &self,
        new_addrs: &[SocketAddr],
        weights: &[(SocketAddr, u32)],
        failure_threshold: u32,
        recovery_timeout: Duration,
    ) -> BackendReconcile {
        let current = self.backends.load();
        let added = new_addrs
            .iter()
            .copied()
            .filter(|a| !current.iter().any(|b| b.address == *a))
            .collect();
        let removed = current
            .iter()
            .map(|b| b.address)
            .filter(|a| !new_addrs.contains(a))
            .collect();
        let next: Vec<Arc<BackendState>> = new_addrs
            .iter()
            .map(|&addr| {
                current
                    .iter()
                    .find(|b| b.address == addr)
                    .map(Arc::clone)
                    .unwrap_or_else(|| {
                        Arc::new(BackendState::new(
                            addr,
                            Arc::clone(&self.pool_name),
                            self.keepalive_cfg.clone(),
                            1,
                        ))
                    })
            })
            .collect();
        apply_weights(&next, weights);
        self.failure_threshold
            .store(failure_threshold, Ordering::Relaxed);
        self.recovery_timeout_millis
            .store(recovery_timeout.as_millis() as u64, Ordering::Relaxed);
        self.publish(next);
        BackendReconcile { added, removed }
    }

    /// apply configured weights to the current backend set, matching by address.
    /// addresses not in `weights` keep what they have; entries with no matching
    /// backend are ignored, since membership is reconcile's job. a weight is live,
    /// which is what lets a reload drain a backend (weight 0) without a restart.
    pub fn set_weights(&self, weights: &[(SocketAddr, u32)]) {
        let backends = self.backends.load();
        apply_weights(&backends.list, weights);
        if self.hashed {
            self.publish(backends.list.clone());
        }
    }

    pub fn with_hash_ring(mut self) -> Self {
        self.hashed = true;
        let list = self.backends.load().list.clone();
        self.publish(list);
        self
    }

    fn publish(&self, list: Vec<Arc<BackendState>>) {
        let ring = self
            .hashed
            .then(|| Ring::build(list.iter().map(|b| (b.address, b.weight()))));
        self.backends.store(Arc::new(Backends { list, ring }));
    }

    /// pool-wide keepalive configuration. used by the sweeper to derive its tick interval
    /// and to skip pools with keepalive disabled.
    pub fn keepalive_cfg(&self) -> &KeepaliveConfig {
        &self.keepalive_cfg
    }

    pub fn name(&self) -> &str {
        &self.pool_name
    }

    pub fn len(&self) -> usize {
        self.backends.load().len()
    }

    pub fn is_empty(&self) -> bool {
        self.backends.load().is_empty()
    }

    pub fn recovery_timeout(&self) -> Duration {
        Duration::from_millis(self.recovery_timeout_millis.load(Ordering::Relaxed))
    }

    pub fn failure_threshold(&self) -> u32 {
        self.failure_threshold.load(Ordering::Relaxed)
    }

    /// owned snapshot of the current backend set, safe to hold across await points.
    /// hot readers (RR selection, health probe, sweeper) load one per call.
    pub fn snapshot(&self) -> Arc<Backends> {
        self.backends.load_full()
    }

    /// clone the Arc'd state at index. callers are tests and diagnostics; the RR hot
    /// path indexes a `snapshot()` directly instead of paying a clone per backend.
    pub fn get(&self, idx: usize) -> Arc<BackendState> {
        Arc::clone(&self.backends.load()[idx])
    }

    /// look up an Arc-wrapped BackendState by address. used by L7 checkout to thread
    /// the state into KeepaliveCache::checkout without re-allocating.
    pub fn state_for(&self, addr: SocketAddr) -> Option<Arc<BackendState>> {
        self.backends
            .load()
            .iter()
            .find(|b| b.address == addr)
            .map(Arc::clone)
    }

    pub fn record_failure(&self, addr: SocketAddr) {
        let Some(backend) = self.find(addr) else {
            return;
        };
        let prev = backend.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        let state = backend.circuit_state();

        match state {
            CircuitState::Closed if prev + 1 >= self.failure_threshold.load(Ordering::Relaxed) => {
                backend
                    .circuit
                    .store(CircuitState::Open as u8, Ordering::Release);
                backend
                    .open_since
                    .store(monotonic_millis(), Ordering::Relaxed);
                tracing::warn!(%addr, pool = %self.pool_name, "circuit opened after {} failures", prev + 1);
                metrics::gauge!(
                    "kntx_backend_health",
                    "pool" => self.pool_name.to_string(),
                    "backend" => addr.to_string(),
                )
                .set(0.0);
                metrics::gauge!(
                    "kntx_circuit_breaker_state",
                    "pool" => self.pool_name.to_string(),
                    "backend" => addr.to_string(),
                )
                .set(CircuitState::Open as u8 as f64);
                // flush stale idle conns now that the circuit is open;
                // circuit was flipped first so concurrent checkouts skip
                // this backend via is_available() before they pop anything.
                backend
                    .keepalive
                    .flush_all(&backend.total_count, &self.pool_name, addr);
            }
            CircuitState::HalfOpen => {
                backend
                    .circuit
                    .store(CircuitState::Open as u8, Ordering::Release);
                backend
                    .open_since
                    .store(monotonic_millis(), Ordering::Relaxed);
                tracing::warn!(%addr, pool = %self.pool_name, "half-open probe failed, circuit re-opened");
                metrics::gauge!(
                    "kntx_circuit_breaker_state",
                    "pool" => self.pool_name.to_string(),
                    "backend" => addr.to_string(),
                )
                .set(CircuitState::Open as u8 as f64);
                backend
                    .keepalive
                    .flush_all(&backend.total_count, &self.pool_name, addr);
            }
            _ => {}
        }
    }

    pub fn record_success(&self, addr: SocketAddr) {
        let Some(backend) = self.find(addr) else {
            return;
        };
        backend.consecutive_failures.store(0, Ordering::Relaxed);
        let state = backend.circuit_state();

        if state == CircuitState::HalfOpen || state == CircuitState::Open {
            backend
                .circuit
                .store(CircuitState::Closed as u8, Ordering::Release);
            tracing::info!(%addr, pool = %self.pool_name, "circuit closed, backend recovered");
            metrics::gauge!(
                "kntx_backend_health",
                "pool" => self.pool_name.to_string(),
                "backend" => addr.to_string(),
            )
            .set(1.0);
            metrics::gauge!(
                "kntx_circuit_breaker_state",
                "pool" => self.pool_name.to_string(),
                "backend" => addr.to_string(),
            )
            .set(CircuitState::Closed as u8 as f64);
        }
    }

    /// emit initial health metrics for all backends so dashboards show them from startup
    pub fn emit_initial_metrics(&self) {
        for backend in self.backends.load().iter() {
            let addr = backend.address.to_string();
            metrics::gauge!(
                "kntx_backend_health",
                "pool" => self.pool_name.to_string(),
                "backend" => addr.clone(),
            )
            .set(1.0);
            metrics::gauge!(
                "kntx_circuit_breaker_state",
                "pool" => self.pool_name.to_string(),
                "backend" => addr.clone(),
            )
            .set(0.0);
            metrics::gauge!(
                "kntx_backend_active",
                "pool" => backend.pool_label,
                "backend" => backend.backend_label,
            )
            .set(0.0);
            // seeded from state, not config: a reload already stored the new
            // weight here, and a backend that survives keeps the one it has.
            metrics::gauge!(
                "kntx_backend_weight",
                "pool" => backend.pool_label,
                "backend" => backend.backend_label,
            )
            .set(backend.weight() as f64);
        }
        if self.hashed {
            metrics::counter!(
                "kntx_hash_key_missing_total",
                "pool" => intern_label(&self.pool_name),
            )
            .increment(0);
        }
    }

    fn find(&self, addr: SocketAddr) -> Option<Arc<BackendState>> {
        self.backends
            .load()
            .iter()
            .find(|b| b.address == addr)
            .map(Arc::clone)
    }
}

impl Backends {
    pub fn ring(&self) -> Option<&Ring> {
        self.ring.as_ref()
    }
}

impl Deref for Backends {
    type Target = [Arc<BackendState>];

    fn deref(&self) -> &Self::Target {
        &self.list
    }
}

fn apply_weights(backends: &[Arc<BackendState>], weights: &[(SocketAddr, u32)]) {
    for (addr, weight) in weights {
        if let Some(backend) = backends.iter().find(|b| b.address == *addr) {
            backend.set_weight(*weight);
        }
    }
}

pub struct HealthChecker {
    pool: Arc<BackendPool>,
    interval: Duration,
    connect_timeout: Duration,
}

impl HealthChecker {
    pub fn new(pool: Arc<BackendPool>, interval: Duration, connect_timeout: Duration) -> Self {
        Self {
            pool,
            interval,
            connect_timeout,
        }
    }

    /// spawn the health check loop as a background task.
    /// exits cleanly when the shutdown receiver fires.
    pub fn spawn(self, mut shutdown: watch::Receiver<()>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                self.probe_cycle().await;
                tokio::select! {
                    _ = tokio::time::sleep(self.interval) => {}
                    _ = shutdown.changed() => {
                        tracing::info!(pool = %self.pool.name(), "health checker exiting");
                        return;
                    }
                }
            }
        })
    }

    async fn probe_cycle(&self) {
        // owned snapshot: the connect below is an await point, so a Guard must not be held.
        let backends = self.pool.snapshot();
        for backend in backends.iter() {
            let addr = backend.address();
            let start = std::time::Instant::now();

            let result = tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await;

            let duration = start.elapsed();

            match result {
                Ok(Ok(_)) => {
                    self.pool.record_success(addr);
                }
                _ => {
                    self.pool.record_failure(addr);
                }
            }

            metrics::histogram!(
                "kntx_health_check_duration_seconds",
                "pool" => self.pool.name().to_string(),
                "backend" => addr.to_string(),
            )
            .record(duration.as_secs_f64());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    const ADDR: &str = "127.0.0.1:3001";

    fn make_pool(addrs: &[&str], threshold: u32, recovery_secs: u64) -> Arc<BackendPool> {
        let addrs: Vec<SocketAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        Arc::new(BackendPool::new(
            "test".into(),
            addrs,
            threshold,
            Duration::from_secs(recovery_secs),
            KeepaliveConfig::default(),
        ))
    }

    #[test]
    fn circuit_starts_closed() {
        let pool = make_pool(&[ADDR], 3, 10);
        assert_eq!(pool.get(0).circuit_state(), CircuitState::Closed);
    }

    #[test]
    fn failures_below_threshold_stays_closed() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.record_failure(addr);
        pool.record_failure(addr);
        assert_eq!(pool.get(0).circuit_state(), CircuitState::Closed);
        assert_eq!(pool.get(0).consecutive_failures.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn failures_at_threshold_opens_circuit() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.record_failure(addr);
        pool.record_failure(addr);
        pool.record_failure(addr);
        assert_eq!(pool.get(0).circuit_state(), CircuitState::Open);
    }

    #[test]
    fn open_circuit_not_available() {
        let pool = make_pool(&[ADDR], 1, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.record_failure(addr);
        assert_eq!(pool.get(0).circuit_state(), CircuitState::Open);
        assert!(!pool.get(0).is_available(pool.recovery_timeout()));
    }

    #[test]
    fn open_circuit_available_after_recovery_timeout() {
        let pool = make_pool(&[ADDR], 1, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.record_failure(addr);
        assert_eq!(pool.get(0).circuit_state(), CircuitState::Open);

        assert!(pool.get(0).is_available(Duration::ZERO));
        assert_eq!(pool.get(0).circuit_state(), CircuitState::HalfOpen);
    }

    #[test]
    fn half_open_not_available() {
        let pool = make_pool(&[ADDR], 1, 10);
        pool.get(0)
            .circuit
            .store(CircuitState::HalfOpen as u8, Ordering::Relaxed);
        assert!(!pool.get(0).is_available(pool.recovery_timeout()));
    }

    #[test]
    fn only_one_half_open_probe() {
        let pool: Arc<BackendPool> = Arc::new(BackendPool::new(
            "test".into(),
            vec![ADDR.parse().unwrap()],
            1,
            Duration::from_secs(10),
            KeepaliveConfig::default(),
        ));

        pool.get(0)
            .circuit
            .store(CircuitState::Open as u8, Ordering::Release);

        let wins = Arc::new(std::sync::atomic::AtomicU32::new(0));

        std::thread::scope(|s| {
            for _ in 0..16 {
                let pool = Arc::clone(&pool);
                let wins = Arc::clone(&wins);
                s.spawn(move || {
                    if pool.get(0).is_available(Duration::ZERO) {
                        wins.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(
            wins.load(Ordering::Relaxed),
            1,
            "exactly one thread should win the CAS"
        );
        assert_eq!(pool.get(0).circuit_state(), CircuitState::HalfOpen);
    }

    #[test]
    fn success_on_half_open_closes_circuit() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.get(0)
            .circuit
            .store(CircuitState::HalfOpen as u8, Ordering::Release);
        pool.get(0).consecutive_failures.store(3, Ordering::Relaxed);

        pool.record_success(addr);

        assert_eq!(pool.get(0).circuit_state(), CircuitState::Closed);
        assert_eq!(pool.get(0).consecutive_failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failure_on_half_open_reopens() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.get(0)
            .circuit
            .store(CircuitState::HalfOpen as u8, Ordering::Release);

        let before = monotonic_millis();
        pool.record_failure(addr);
        let after = monotonic_millis();

        assert_eq!(pool.get(0).circuit_state(), CircuitState::Open);
        let ts = pool.get(0).open_since.load(Ordering::Relaxed);
        assert!(ts >= before && ts <= after + 1);
    }

    #[test]
    fn record_success_resets_failures() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.record_failure(addr);
        pool.record_failure(addr);
        assert_eq!(pool.get(0).consecutive_failures.load(Ordering::Relaxed), 2);

        pool.record_success(addr);
        assert_eq!(pool.get(0).consecutive_failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn all_backends_unavailable() {
        let pool = make_pool(&["127.0.0.1:3001", "127.0.0.1:3002"], 1, 60);
        let addr1: SocketAddr = "127.0.0.1:3001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:3002".parse().unwrap();
        pool.record_failure(addr1);
        pool.record_failure(addr2);

        let recovery = pool.recovery_timeout();
        let any_available = pool.snapshot().iter().any(|b| b.is_available(recovery));
        assert!(!any_available);
    }

    #[test]
    fn record_success_on_open_closes_directly() {
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.get(0)
            .circuit
            .store(CircuitState::Open as u8, Ordering::Release);

        pool.record_success(addr);

        assert_eq!(pool.get(0).circuit_state(), CircuitState::Closed);
    }

    #[test]
    fn not_saturated_when_max_total_zero() {
        let cfg = KeepaliveConfig {
            max_idle: 4,
            idle_conn_ttl_secs: 60,
            max_total: 0,
        };
        let addr: SocketAddr = ADDR.parse().unwrap();
        let state = BackendState::new(addr, "test".into(), cfg, 1);
        state.total_count.0.store(999, Ordering::SeqCst);
        assert!(
            !state.is_saturated(),
            "max_total=0 means unlimited, never saturated"
        );
    }

    #[test]
    fn not_saturated_below_cap() {
        let cfg = KeepaliveConfig {
            max_idle: 4,
            idle_conn_ttl_secs: 60,
            max_total: 5,
        };
        let addr: SocketAddr = ADDR.parse().unwrap();
        let state = BackendState::new(addr, "test".into(), cfg, 1);
        state.total_count.0.store(4, Ordering::SeqCst);
        assert!(!state.is_saturated());
    }

    #[test]
    fn saturated_at_cap() {
        let cfg = KeepaliveConfig {
            max_idle: 4,
            idle_conn_ttl_secs: 60,
            max_total: 5,
        };
        let addr: SocketAddr = ADDR.parse().unwrap();
        let state = BackendState::new(addr, "test".into(), cfg, 1);
        state.total_count.0.store(5, Ordering::SeqCst);
        assert!(state.is_saturated());
    }

    #[test]
    fn is_available_ignores_saturation() {
        // saturated but circuit closed → is_available must return true;
        // saturation enforcement lives at the checkout layer, not in RR selection.
        let cfg = KeepaliveConfig {
            max_idle: 1,
            idle_conn_ttl_secs: 60,
            max_total: 1,
        };
        let addr: SocketAddr = ADDR.parse().unwrap();
        let state = BackendState::new(addr, "test".into(), cfg, 1);
        state.total_count.0.store(1, Ordering::SeqCst); // at cap
        assert!(state.is_saturated(), "precondition: backend is saturated");
        assert!(
            state.is_available(Duration::from_secs(60)),
            "is_available must be circuit-only, not consult saturation"
        );
    }

    #[test]
    fn sweep_stale_keepalive_decrements_count() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg = KeepaliveConfig {
                max_idle: 4,
                idle_conn_ttl_secs: 1,
                max_total: 0,
            };
            let state = Arc::new(BackendState::new(addr, "test".into(), cfg, 1));

            // push a stale idle (last_used far in the past)
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _s = listener.accept().await.unwrap();
            state
                .keepalive
                .push_test_idle(stream, std::time::Instant::now() - Duration::from_secs(10));
            state.total_count.0.store(1, Ordering::SeqCst);

            state.sweep_stale_keepalive();

            assert_eq!(
                state.total_count.0.load(Ordering::SeqCst),
                0,
                "stale conn must be dropped and counter decremented"
            );
            assert_eq!(state.keepalive.queue_len(), 0);
        });
    }

    #[test]
    fn flush_on_circuit_open_clears_cache() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = listener.local_addr().unwrap();

            let cfg = KeepaliveConfig {
                max_idle: 5,
                idle_conn_ttl_secs: 60,
                max_total: 0,
            };
            let pool = Arc::new(BackendPool::new(
                "flush_test".into(),
                vec![backend_addr],
                1, // circuit opens after 1 failure
                Duration::from_secs(60),
                cfg,
            ));

            // manually fill the keepalive cache with 3 idle conns
            for _ in 0..3 {
                let stream = tokio::net::TcpStream::connect(backend_addr).await.unwrap();
                let _s = listener.accept().await.unwrap();
                pool.get(0)
                    .keepalive
                    .push_test_idle(stream, std::time::Instant::now());
            }
            pool.get(0).total_count.0.store(3, Ordering::Relaxed);
            assert_eq!(pool.get(0).keepalive.queue_len(), 3);

            // trigger circuit open via record_failure
            pool.record_failure(backend_addr);
            assert_eq!(pool.get(0).circuit_state(), CircuitState::Open);

            // cache must be flushed and total_count zeroed
            assert_eq!(
                pool.get(0).total_count.0.load(Ordering::Relaxed),
                0,
                "flush_all must decrement total_count for each drained idle"
            );
            assert_eq!(
                pool.get(0).keepalive.queue_len(),
                0,
                "cache must be empty after circuit opens"
            );
        });
    }

    #[test]
    fn reconcile_preserves_circuit_state_for_survivor() {
        // trip A's circuit open, then reconcile with A still present (B removed, C added).
        // A must stay Open - reloading unrelated changes cannot reset a live circuit breaker.
        let pool = make_pool(&["127.0.0.1:3001", "127.0.0.1:3002"], 1, 30);
        let a: SocketAddr = "127.0.0.1:3001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:3002".parse().unwrap();
        let c: SocketAddr = "127.0.0.1:3003".parse().unwrap();
        pool.record_failure(a);
        assert_eq!(
            pool.state_for(a).unwrap().circuit_state(),
            CircuitState::Open
        );

        let diff = pool.reconcile(&[a, c], &[], 1, Duration::from_secs(30));

        assert_eq!(diff.added, vec![c]);
        assert_eq!(diff.removed, vec![b]);
        assert_eq!(pool.len(), 2);
        assert_eq!(
            pool.state_for(a).unwrap().circuit_state(),
            CircuitState::Open,
            "surviving backend's circuit must ride the reload"
        );
        assert_eq!(
            pool.state_for(c).unwrap().circuit_state(),
            CircuitState::Closed,
            "newly added backend starts closed"
        );
        assert!(pool.state_for(b).is_none(), "removed backend is gone");
    }

    #[test]
    fn reconcile_noop_keeps_same_state_arc() {
        // an identical address set preserves the exact BackendState instance.
        let pool = make_pool(&[ADDR], 3, 10);
        let addr: SocketAddr = ADDR.parse().unwrap();
        let before = pool.state_for(addr).unwrap();
        let diff = pool.reconcile(&[addr], &[], 3, Duration::from_secs(10));
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        let after = pool.state_for(addr).unwrap();
        assert!(
            Arc::ptr_eq(&before, &after),
            "unchanged backend keeps its Arc"
        );
    }

    fn hash_pool(addrs: &[SocketAddr]) -> BackendPool {
        BackendPool::new(
            "test".into(),
            addrs.to_vec(),
            3,
            Duration::from_secs(10),
            KeepaliveConfig::default(),
        )
        .with_hash_ring()
    }

    fn published_owners(pool: &BackendPool) -> Vec<SocketAddr> {
        let snap = pool.snapshot();
        let ring = snap.ring().expect("hash pool publishes a ring");
        (0..1000u64)
            .map(|i| {
                let idx = ring.owner(crate::balancer::ring::hash64(&i.to_le_bytes()));
                snap[idx.unwrap()].address()
            })
            .collect()
    }

    fn expected_owners(list: &[(SocketAddr, u32)]) -> Vec<SocketAddr> {
        let ring = Ring::build(list.iter().copied());
        (0..1000u64)
            .map(|i| {
                list[ring
                    .owner(crate::balancer::ring::hash64(&i.to_le_bytes()))
                    .unwrap()]
                .0
            })
            .collect()
    }

    fn addrs(n: u16) -> Vec<SocketAddr> {
        (0..n)
            .map(|i| SocketAddr::from(([127, 0, 0, 1], 3001 + i)))
            .collect()
    }

    #[test]
    fn hash_pool_reconcile_rebuilds_ring() {
        let a = addrs(4);
        let pool = hash_pool(&a[..3]);
        assert_eq!(
            published_owners(&pool),
            expected_owners(&[(a[0], 1), (a[1], 1), (a[2], 1)])
        );

        pool.reconcile(&[a[0], a[2], a[3]], &[], 3, Duration::from_secs(10));
        assert_eq!(
            published_owners(&pool),
            expected_owners(&[(a[0], 1), (a[2], 1), (a[3], 1)])
        );
    }

    #[test]
    fn hash_pool_reconcile_applies_weights_in_one_store() {
        let a = addrs(3);
        let pool = hash_pool(&a[..2]);
        pool.reconcile(&a, &[(a[2], 3)], 3, Duration::from_secs(10));
        assert_eq!(
            published_owners(&pool),
            expected_owners(&[(a[0], 1), (a[1], 1), (a[2], 3)]),
            "the first ring with the new backend must already carry its weight"
        );
    }

    #[test]
    fn hash_pool_set_weights_zero_removes_backend_from_ring() {
        let a = addrs(3);
        let pool = hash_pool(&a);
        pool.set_weights(&[(a[1], 0)]);
        assert_eq!(
            published_owners(&pool),
            expected_owners(&[(a[0], 1), (a[2], 1)])
        );
    }

    #[test]
    fn reconcile_updates_health_thresholds() {
        // start lenient, reconcile the threshold down to 1: a single failure must now open.
        let pool = make_pool(&[ADDR], 5, 60);
        let addr: SocketAddr = ADDR.parse().unwrap();
        pool.reconcile(&[addr], &[], 1, Duration::from_secs(7));
        assert_eq!(pool.recovery_timeout(), Duration::from_secs(7));
        pool.record_failure(addr);
        assert_eq!(
            pool.state_for(addr).unwrap().circuit_state(),
            CircuitState::Open,
            "reloaded failure_threshold=1 must take effect"
        );
    }

    #[test]
    fn reconcile_preserves_keepalive_cache_for_survivor() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg = KeepaliveConfig {
                max_idle: 4,
                idle_conn_ttl_secs: 60,
                max_total: 0,
            };
            let pool = Arc::new(BackendPool::new(
                "test".into(),
                vec![addr],
                3,
                Duration::from_secs(10),
                cfg,
            ));

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _s = listener.accept().await.unwrap();
            pool.get(0)
                .keepalive
                .push_test_idle(stream, std::time::Instant::now());
            assert_eq!(pool.get(0).keepalive.queue_len(), 1);

            // reconcile keeping the same address plus a new one
            let other: SocketAddr = "127.0.0.1:3999".parse().unwrap();
            pool.reconcile(&[addr, other], &[], 3, Duration::from_secs(10));

            assert_eq!(
                pool.state_for(addr).unwrap().keepalive.queue_len(),
                1,
                "surviving backend keeps its warm keepalive conns across reload"
            );
        });
    }
}
