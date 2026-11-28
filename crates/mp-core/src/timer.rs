//! Single-alarm persisted deadline multiplexer for Cloudflare Durable Objects.
//! Solves the Cloudflare single-`setAlarm()` slot overwrite bug by maintaining
//! an ordered set of typed deadlines and always arming `MIN(due_ms)`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TimerKind {
    ConnectDeadline = 1,
    ReservationExpiry = 2,
    LeaderDisconnectGrace = 3,
    MemberDisconnectGrace = 4,
    EmptyPartyDisband = 5,
    LivenessSweep = 6,
    RevocationRevalidate = 7,
    OutboxRetry = 8,
    NoncePrune = 9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerEntry {
    pub timer_id: u64,
    pub due_ms: u64,
    pub kind: TimerKind,
    pub target_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerMux {
    next_id: u64,
    entries: BTreeMap<u64, TimerEntry>,
}

impl Default for TimerMux {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerMux {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

    /// Replaces any existing timer with the same `(kind, target_id)` and schedules `due_ms`.
    pub fn schedule(&mut self, kind: TimerKind, target_id: u64, due_ms: u64) -> u64 {
        self.cancel(kind, target_id);
        let id = self.next_id;
        self.next_id = if self.next_id >= mp_protocol::MAX_SAFE_ID {
            1
        } else {
            self.next_id + 1
        };
        self.entries.insert(
            id,
            TimerEntry {
                timer_id: id,
                due_ms,
                kind,
                target_id,
            },
        );
        id
    }

    pub fn cancel(&mut self, kind: TimerKind, target_id: u64) {
        self.entries
            .retain(|_, e| !(e.kind == kind && e.target_id == target_id));
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Exact timestamp to pass to Cloudflare `ctx.storage.setAlarm(...)`.
    pub fn next_alarm_ms(&self) -> Option<u64> {
        self.entries.values().map(|e| e.due_ms).min()
    }

    /// Drains all timers with `due_ms <= now_ms` in deterministic `(due_ms, kind, target_id, timer_id)` order.
    pub fn drain_due(&mut self, now_ms: u64) -> Vec<TimerEntry> {
        let mut due: Vec<TimerEntry> = self
            .entries
            .values()
            .copied()
            .filter(|e| e.due_ms <= now_ms)
            .collect();
        due.sort_by_key(|e| (e.due_ms, e.kind, e.target_id, e.timer_id));
        for e in &due {
            self.entries.remove(&e.timer_id);
        }
        due
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
