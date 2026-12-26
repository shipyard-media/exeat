use exeat_core::{Approval, ApprovalState, Inbox};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub struct Broker {
    inner: Mutex<Inbox>,
    cv: Condvar,
}

impl Broker {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inbox::default()),
            cv: Condvar::new(),
        }
    }

    pub fn submit(&self, approval: Approval) {
        self.inner.lock().expect("inbox").submit(approval);
        self.cv.notify_all();
    }

    pub fn pending(&self) -> Vec<Approval> {
        self.inner
            .lock()
            .expect("inbox")
            .pending()
            .into_iter()
            .cloned()
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<Approval> {
        self.inner.lock().expect("inbox").get(id).cloned()
    }

    pub fn resolve(&self, id: &str, approve: bool) -> Result<Approval, String> {
        let mut guard = self.inner.lock().expect("inbox");
        let item = guard
            .resolve(id, approve)
            .map_err(|err| err.to_string())?
            .clone();
        self.cv.notify_all();
        Ok(item)
    }

    pub fn wait(&self, id: &str, timeout: Duration) -> Result<ApprovalState, String> {
        self.wait_while(id, timeout, || true)
    }

    /// As [`Self::wait`], but no longer than `wanted` says there is someone
    /// to wait for: asked every few seconds, and the ask expires with it.
    pub fn wait_while(
        &self,
        id: &str,
        timeout: Duration,
        wanted: impl Fn() -> bool,
    ) -> Result<ApprovalState, String> {
        const LOOK: Duration = Duration::from_secs(3);
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.lock().expect("inbox");
        loop {
            let state = guard
                .get(id)
                .map(|item| item.state)
                .ok_or_else(|| "approval not found".to_string())?;
            if state != ApprovalState::Pending {
                return Ok(state);
            }
            let now = Instant::now();
            if now >= deadline || !wanted() {
                let _ = guard.expire(id);
                self.cv.notify_all();
                return Err("approval timed out".into());
            }
            let (next, wait) = self
                .cv
                .wait_timeout(guard, (deadline - now).min(LOOK))
                .map_err(|_| "approval wait interrupted".to_string())?;
            guard = next;
            if wait.timed_out() && Instant::now() >= deadline {
                return match guard.get(id).map(|item| item.state) {
                    Some(ApprovalState::Pending) => {
                        let _ = guard.expire(id);
                        self.cv.notify_all();
                        Err("approval timed out".into())
                    }
                    None => Err("approval timed out".into()),
                    Some(other) => Ok(other),
                };
            }
        }
    }
}
