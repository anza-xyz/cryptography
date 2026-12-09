//! A minimal persistent thread pool with a blocking `par_for`.
//!
//! Workers sleep on a condvar between calls. `par_for` publishes one task, takes part in it
//! itself and returns once every index has been processed, so it never depends on a worker
//! actually waking up.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long an idle worker polls for new work before parking on the condvar.
const SPIN: Duration = Duration::from_micros(200);

type Job = dyn Fn(usize) + Sync;

struct Task {
    /// Lifetime-erased pointer to the closure; only dereferenced while `par_for` is blocked.
    f: *const Job,
    n: usize,
    next: AtomicUsize,
    done: AtomicUsize,
    /// How many more workers may still join this task.
    slots: AtomicUsize,
    /// Set if any job panicked; `par_for` then panics after every job has finished.
    panicked: AtomicBool,
}

// SAFETY: `f` points to a `Sync` closure and is only used while the owning `par_for` call is alive.
unsafe impl Send for Task {}
unsafe impl Sync for Task {}

impl Task {
    fn work(&self) {
        loop {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            if i >= self.n {
                return;
            }
            // SAFETY: `i < n` means `par_for` has not returned yet (it waits for `done == n`).
            // A panic must not unwind out of here: `done` has to reach `n` so that `par_for` neither
            // hangs nor returns (invalidating `f`) while other threads still run jobs.
            if catch_unwind(AssertUnwindSafe(|| unsafe { (*self.f)(i) })).is_err() {
                self.panicked.store(true, Ordering::Relaxed);
            }
            self.done.fetch_add(1, Ordering::Release);
        }
    }
}

struct State {
    task: Option<Arc<Task>>,
}

struct Pool {
    state: Mutex<State>,
    cv: Condvar,
    epoch: AtomicU64,
    /// Serialises callers; a second concurrent caller simply runs serially.
    run_lock: Mutex<()>,
    workers: usize,
}

fn pool() -> &'static Pool {
    static POOL: OnceLock<&'static Pool> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).saturating_sub(1);
        let pool: &'static Pool = Box::leak(Box::new(Pool {
            state: Mutex::new(State { task: None }),
            cv: Condvar::new(),
            epoch: AtomicU64::new(0),
            run_lock: Mutex::new(()),
            workers,
        }));
        for _ in 0..workers {
            std::thread::spawn(move || worker(pool));
        }
        pool
    })
}

fn worker(pool: &'static Pool) {
    let mut seen = 0u64;
    loop {
        // Spin briefly before sleeping: consecutive phases and back-to-back signatures then start
        // without paying the condvar wake-up latency.
        let spin_start = Instant::now();
        while pool.epoch.load(Ordering::Acquire) == seen && spin_start.elapsed() < SPIN {
            std::hint::spin_loop();
        }
        let task = {
            let mut st = pool.state.lock().unwrap();
            while pool.epoch.load(Ordering::Acquire) == seen {
                st = pool.cv.wait(st).unwrap();
            }
            seen = pool.epoch.load(Ordering::Acquire);
            st.task.clone()
        };
        if let Some(t) = task {
            if t.slots.try_update(Ordering::AcqRel, Ordering::Acquire, |s| s.checked_sub(1)).is_ok() {
                t.work();
            }
        }
    }
}

/// Runs `f(0..n)` on up to `threads` threads (the caller included; `0` = all cores) and waits.
pub fn par_for(threads: usize, n: usize, f: &(dyn Fn(usize) + Sync)) {
    let p = pool();
    let threads = if threads == 0 { p.workers + 1 } else { threads.min(p.workers + 1) };
    let guard = (threads > 1 && n > 1).then(|| p.run_lock.try_lock().ok()).flatten();
    if guard.is_none() {
        (0..n).for_each(f);
        return;
    }
    // SAFETY: the erased lifetime is never used after this function returns (see `Task::work`).
    let f: *const Job = unsafe { std::mem::transmute::<*const (dyn Fn(usize) + Sync + '_), *const Job>(f) };
    let task = Arc::new(Task {
        f,
        n,
        next: AtomicUsize::new(0),
        done: AtomicUsize::new(0),
        slots: AtomicUsize::new((threads - 1).min(n - 1)),
        panicked: AtomicBool::new(false),
    });
    {
        // The epoch must change under the lock, or a worker about to sleep could miss the wake-up.
        let mut st = p.state.lock().unwrap();
        st.task = Some(task.clone());
        p.epoch.fetch_add(1, Ordering::Release);
    }
    p.cv.notify_all();
    task.work();
    while task.done.load(Ordering::Acquire) < n {
        std::thread::yield_now();
    }
    p.state.lock().unwrap().task = None;
    assert!(!task.panicked.load(Ordering::Relaxed), "a par_for job panicked");
}

/// Number of threads `par_for` may use (the workers plus the caller).
pub fn max_threads() -> usize {
    pool().workers + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_panic_is_propagated_without_hanging() {
        let r = catch_unwind(|| par_for(0, 64, &|i| assert_ne!(i, 40)));
        assert!(r.is_err());
        // The pool is still usable afterwards.
        let sum = AtomicUsize::new(0);
        par_for(0, 64, &|i| {
            sum.fetch_add(i, Ordering::Relaxed);
        });
        assert_eq!(sum.into_inner(), 63 * 64 / 2);
    }
}
