//! The statuses of `tools.umbrae.space.putDelegations`, one per distinct
//! space handed over.

/// What an app answers for one space in a handoff: `#result`'s `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DelegationStatus {
    /// The app holds a fresh credential. For a profile or block space it
    /// has also synced the space before answering.
    Ok,
    /// Still working when the app's time ran out; it may still land. The
    /// client doesn't mint again for it until `wanted` lists it or
    /// `callAgainBy`.
    Pending,
    /// The space's host refused: no such space, the token spent or
    /// expired, or `allowedApps` leaves the app out. The client fixes the
    /// cause, then mints again.
    Refused,
    /// The entry is malformed, the token isn't the caller's or isn't for
    /// this space, or the caller may not delegate this kind of space. A
    /// client bug: it stops.
    Invalid,
    /// The app doesn't read this kind of space by delegation, or doesn't
    /// want it from this caller. The client stops sending it here.
    NotWanted,
    /// A transient failure, at the host or the app. The client tries again
    /// later.
    Unavailable,
    /// A withdraw was done.
    Withdrawn,
}

impl DelegationStatus {
    /// Every status, in the lexicon's order of `knownValues`.
    pub const ALL: [DelegationStatus; 7] = [
        DelegationStatus::Ok,
        DelegationStatus::Pending,
        DelegationStatus::Refused,
        DelegationStatus::Invalid,
        DelegationStatus::NotWanted,
        DelegationStatus::Unavailable,
        DelegationStatus::Withdrawn,
    ];

    /// The value on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            DelegationStatus::Ok => "ok",
            DelegationStatus::Pending => "pending",
            DelegationStatus::Refused => "refused",
            DelegationStatus::Invalid => "invalid",
            DelegationStatus::NotWanted => "notWanted",
            DelegationStatus::Unavailable => "unavailable",
            DelegationStatus::Withdrawn => "withdrawn",
        }
    }

    /// A status from the wire. `None` for a value this version doesn't
    /// know, which a client treats as `Unavailable`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl std::fmt::Display for DelegationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
