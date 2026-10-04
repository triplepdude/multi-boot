//! The progress log the UI follows.
//!
//! An append-only list of JSON events plus a condition variable, rather than a channel
//! per viewer. The reason is reloads: an install takes long enough that a browser may
//! be refreshed, a tab restored, or the kiosk's compositor restarted partway through,
//! and with a channel each of those would resume at "nothing has happened yet" while a
//! disk was being rewritten underneath. Readers here start at index 0 and catch up, so
//! reconnecting shows the whole run.

use std::sync::{Arc, Condvar, Mutex};

/// A shared, append-only event log.
#[derive(Default)]
pub struct Progress {
    state: Mutex<State>,
    wake: Condvar,
}

#[derive(Default)]
struct State {
    events: Vec<String>,
    finished: bool,
}

impl Progress {
    /// A new, empty log.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Append an event, given as a JSON object.
    ///
    /// A poisoned lock is ignored rather than propagated: it means a reader thread
    /// panicked while holding it, and losing progress output is a far worse outcome
    /// than continuing with a log whose contents are still perfectly consistent.
    pub fn push(&self, event: String) {
        if let Ok(mut state) = self.state.lock() {
            if !state.finished {
                state.events.push(event);
            }
        }
        self.wake.notify_all();
    }

    /// Mark the run over, so followers' iterators end.
    pub fn finish(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.finished = true;
        }
        self.wake.notify_all();
    }

    /// Whether the run has ended.
    pub fn finished(&self) -> bool {
        self.state.lock().map(|s| s.finished).unwrap_or(true)
    }

    /// Every event so far.
    pub fn snapshot(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.events.clone())
            .unwrap_or_default()
    }

    /// An iterator over every event, from the beginning, blocking for new ones until
    /// the run finishes.
    pub fn follow(self: &Arc<Self>) -> Follow {
        Follow {
            log: Arc::clone(self),
            next: 0,
        }
    }
}

/// A reader positioned in the log. See [`Progress::follow`].
pub struct Follow {
    log: Arc<Progress>,
    next: usize,
}

impl Iterator for Follow {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let Ok(mut state) = self.log.state.lock() else {
            return None;
        };
        loop {
            if let Some(event) = state.events.get(self.next) {
                self.next += 1;
                return Some(event.clone());
            }
            if state.finished {
                return None;
            }
            state = match self.log.wake.wait(state) {
                Ok(s) => s,
                Err(_) => return None,
            };
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    #[test]
    fn a_follower_sees_events_pushed_before_it_started() {
        // The reload case: the page comes back mid-install and must still show what
        // has already happened.
        let log = Progress::new();
        log.push("a".into());
        log.push("b".into());
        log.finish();
        assert_eq!(log.follow().collect::<Vec<_>>(), vec!["a", "b"]);
    }

    #[test]
    fn two_followers_each_see_everything() {
        let log = Progress::new();
        log.push("a".into());
        log.finish();
        assert_eq!(log.follow().collect::<Vec<_>>(), vec!["a"]);
        assert_eq!(log.follow().collect::<Vec<_>>(), vec!["a"]);
    }

    #[test]
    fn a_follower_blocks_until_an_event_arrives_then_ends_at_finish() {
        let log = Progress::new();
        let reader = {
            let log = Arc::clone(&log);
            std::thread::spawn(move || log.follow().collect::<Vec<_>>())
        };
        for i in 0..5 {
            log.push(format!("event {i}"));
        }
        log.finish();
        let seen = reader.join().unwrap();
        assert_eq!(seen.len(), 5, "{seen:?}");
        assert_eq!(seen[4], "event 4");
    }

    #[test]
    fn pushing_after_finish_is_ignored() {
        // Otherwise a late message from a worker thread would append to a log the UI
        // has already stopped reading, and reappear on the next follow().
        let log = Progress::new();
        log.finish();
        log.push("too late".into());
        assert!(log.snapshot().is_empty());
        assert!(log.finished());
    }
}
