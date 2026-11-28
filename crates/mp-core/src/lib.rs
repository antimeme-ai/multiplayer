#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

pub mod party;
pub mod ratelimit;
pub mod social;
pub mod timer;

pub use party::{
    JoinRequestState, MemberState, PartyCommand, PartyEffect, PartyEngine, PartyError,
    PartyInviteState, PartyStatus,
};
pub use ratelimit::{BucketConfig, TokenBucket};
pub use social::{
    EdgeState, MAX_MUTUAL_FRIENDS, PresenceState, SocialActionResult, SocialEngine, SocialError,
};
pub use timer::{TimerEntry, TimerKind, TimerMux};
