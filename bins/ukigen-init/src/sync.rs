//! Go-style WaitGroup and a one-shot event, on std primitives.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct WaitGroup(Arc<(Mutex<i64>, Condvar)>);

impl WaitGroup {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&self, n: i64) {
        let (m, c) = &*self.0;
        let mut g = m.lock().unwrap();
        *g += n;
        if *g <= 0 {
            c.notify_all();
        }
    }
    pub fn done(&self) {
        self.add(-1);
    }
    pub fn wait(&self) {
        let (m, c) = &*self.0;
        let mut g = m.lock().unwrap();
        while *g > 0 {
            g = c.wait(g).unwrap();
        }
    }
    /// Returns true if the count reached zero before the timeout.
    pub fn wait_timeout(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let (m, c) = &*self.0;
        let mut g = m.lock().unwrap();
        while *g > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = c.wait_timeout(g, deadline - now).unwrap().0;
        }
        true
    }
}

/// Fires once; any number of waiters.
#[derive(Clone, Default)]
pub struct Event(Arc<(Mutex<bool>, Condvar)>);

impl Event {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(&self) {
        let (m, c) = &*self.0;
        *m.lock().unwrap() = true;
        c.notify_all();
    }
    pub fn is_set(&self) -> bool {
        *self.0 .0.lock().unwrap()
    }
    pub fn wait(&self) {
        let (m, c) = &*self.0;
        let mut g = m.lock().unwrap();
        while !*g {
            g = c.wait(g).unwrap();
        }
    }
    /// Returns true if set before the timeout.
    pub fn wait_timeout(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let (m, c) = &*self.0;
        let mut g = m.lock().unwrap();
        while !*g {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = c.wait_timeout(g, deadline - now).unwrap().0;
        }
        true
    }
}

/// Spawn a detached worker thread (like `go f()`), logging errors.
pub fn go<F: FnOnce() -> Result<(), String> + Send + 'static>(f: F) {
    std::thread::spawn(move || {
        if let Err(e) = f() {
            crate::log::severe!("{e}");
        }
    });
}
