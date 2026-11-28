//! Deterministic integer micro-token bucket rate limiter (persisted in DO SQLite
//! so Cloudflare Durable Object hibernation wake-bursts cannot bypass rate limits).
//!
//! Stores exact micro-tokens (`1 whole token = 1_000_000 micro-tokens`) so
//! `elapsed_ms * refill_milli_per_sec` adds with ZERO division and ZERO fractional truncation,
//! preventing high-frequency polling from freezing refill on low-rate buckets.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketConfig {
    /// Maximum burst capacity in whole tokens.
    pub capacity: u32,
    /// Sustained refill rate in milli-tokens per second (e.g., 1000 = 1 token/sec).
    pub refill_milli_per_sec: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBucket {
    /// Exact micro-tokens (`1 whole token = 1_000_000` micro-tokens; `1 milli-token = 1_000` micro-tokens).
    pub tokens_micro: u64,
    pub last_refill_ms: u64,
}

impl TokenBucket {
    pub fn new_full(cfg: BucketConfig, now_ms: u64) -> Self {
        Self {
            tokens_micro: u64::from(cfg.capacity).saturating_mul(1_000_000),
            last_refill_ms: now_ms,
        }
    }

    pub fn tokens_milli(&self) -> u64 {
        self.tokens_micro / 1000
    }

    pub fn refill(&mut self, cfg: BucketConfig, now_ms: u64) {
        if now_ms <= self.last_refill_ms {
            return;
        }
        let elapsed_ms = now_ms - self.last_refill_ms;
        let max_micro = u64::from(cfg.capacity).saturating_mul(1_000_000);
        // 1 ms * 1 milli-token/sec = 1 micro-token -> EXACT integer multiplication, zero remainder loss!
        let added = u128::from(elapsed_ms).saturating_mul(u128::from(cfg.refill_milli_per_sec));
        let added_u64 = u64::try_from(added).unwrap_or(u64::MAX);
        self.tokens_micro = self.tokens_micro.saturating_add(added_u64).min(max_micro);
        self.last_refill_ms = now_ms;
    }

    /// Attempts to consume `cost_tokens`. On rejection, returns `Err(retry_after_ms)`.
    pub fn try_consume(
        &mut self,
        cfg: BucketConfig,
        cost_tokens: u32,
        now_ms: u64,
    ) -> Result<(), u32> {
        if cost_tokens > cfg.capacity {
            return Err(u32::MAX);
        }
        self.refill(cfg, now_ms);
        let cost_micro = u64::from(cost_tokens).saturating_mul(1_000_000);
        if self.tokens_micro >= cost_micro {
            self.tokens_micro -= cost_micro;
            return Ok(());
        }
        let deficit = cost_micro - self.tokens_micro;
        if cfg.refill_milli_per_sec == 0 {
            return Err(u32::MAX);
        }
        let rate = u128::from(cfg.refill_milli_per_sec);
        let clock_debt_ms = self.last_refill_ms.saturating_sub(now_ms);
        let wait_ms = (u128::from(deficit).saturating_add(rate - 1) / rate)
            .saturating_add(u128::from(clock_debt_ms));
        Err(u32::try_from(wait_ms).unwrap_or(u32::MAX).max(1))
    }
}
