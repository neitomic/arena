use std::collections::BTreeMap;
use std::sync::Mutex;

const BUCKETS: &[f64] = &[0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0];

#[derive(Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    create: Hist,
    ready: Hist,
    sandboxes: u64,
    rootfs: BTreeMap<String, u64>,
    registry_allow: u64,
    registry_deny: u64,
    bytes_copied: u64,
}

#[derive(Clone)]
struct Hist {
    buckets: [u64; 7],
    inf: u64,
    sum: f64,
    count: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self {
            buckets: [0; 7],
            inf: 0,
            sum: 0.0,
            count: 0,
        }
    }
}

impl Hist {
    fn observe(&mut self, value: f64) {
        self.count += 1;
        self.sum += value;
        if let Some(idx) = BUCKETS.iter().position(|b| value <= *b) {
            self.buckets[idx] += 1;
        } else {
            self.inf += 1;
        }
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_create(&self, seconds: f64) {
        self.inner.lock().expect("metrics").create.observe(seconds);
    }

    pub fn observe_ready(&self, seconds: f64) {
        self.inner.lock().expect("metrics").ready.observe(seconds);
    }

    pub fn set_sandboxes(&self, n: u64) {
        self.inner.lock().expect("metrics").sandboxes = n;
    }

    pub fn set_rootfs(&self, sandbox_id: &str, bytes: u64) {
        self.inner
            .lock()
            .expect("metrics")
            .rootfs
            .insert(sandbox_id.to_string(), bytes);
    }

    pub fn remove_rootfs(&self, sandbox_id: &str) {
        self.inner
            .lock()
            .expect("metrics")
            .rootfs
            .remove(sandbox_id);
    }

    pub fn registry(&self, allow: bool) {
        let mut inner = self.inner.lock().expect("metrics");
        if allow {
            inner.registry_allow += 1;
        } else {
            inner.registry_deny += 1;
        }
    }

    pub fn add_bytes(&self, n: u64) {
        self.inner.lock().expect("metrics").bytes_copied += n;
    }

    pub fn render(&self) -> String {
        self.render_with(0, 0)
    }

    /// `extra_allow` and `extra_deny` are counters written by the regallow
    /// process. They are added to the in-process registry counters.
    pub fn render_with(&self, extra_allow: u64, extra_deny: u64) -> String {
        let inner = self.inner.lock().expect("metrics");
        let mut out = String::new();
        render_hist(&mut out, "arena_sandbox_create_seconds", &inner.create);
        render_hist(&mut out, "arena_sandbox_ready_seconds", &inner.ready);
        out.push_str("# TYPE arena_sandboxes gauge\n");
        out.push_str(&format!("arena_sandboxes {}\n", inner.sandboxes));
        out.push_str("# TYPE arena_rootfs_allocated_bytes gauge\n");
        for (id, bytes) in &inner.rootfs {
            out.push_str(&format!(
                "arena_rootfs_allocated_bytes{{sandbox_id=\"{id}\"}} {bytes}\n"
            ));
        }
        out.push_str("# TYPE arena_registry_requests_total counter\n");
        out.push_str(&format!(
            "arena_registry_requests_total{{result=\"allow\"}} {}\n",
            inner.registry_allow + extra_allow
        ));
        out.push_str(&format!(
            "arena_registry_requests_total{{result=\"deny\"}} {}\n",
            inner.registry_deny + extra_deny
        ));
        out.push_str("# TYPE arena_bytes_copied_total counter\n");
        out.push_str(&format!(
            "arena_bytes_copied_total {}\n",
            inner.bytes_copied
        ));
        out
    }
}

pub fn read_registry_counters(text: &str) -> (u64, u64) {
    let mut allow = 0;
    let mut deny = 0;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("allow=") {
            allow = value.trim().parse().unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("deny=") {
            deny = value.trim().parse().unwrap_or(0);
        }
    }
    (allow, deny)
}

fn render_hist(out: &mut String, name: &str, hist: &Hist) {
    out.push_str(&format!("# TYPE {name} histogram\n"));
    let mut cumulative = 0;
    for (idx, bound) in BUCKETS.iter().enumerate() {
        cumulative += hist.buckets[idx];
        out.push_str(&format!("{name}_bucket{{le=\"{bound}\"}} {cumulative}\n"));
    }
    cumulative += hist.inf;
    out.push_str(&format!("{name}_bucket{{le=\"+Inf\"}} {cumulative}\n"));
    out.push_str(&format!("{name}_sum {}\n", hist.sum));
    out.push_str(&format!("{name}_count {}\n", hist.count));
}
