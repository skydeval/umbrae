//! The delegation handoff: `tools.umbrae.space.putDelegations`.
//!
//! A client hands an app delegation tokens for the spaces the app reads on
//! its behalf, at any app that does: a serving app, a private account's app,
//! a community app. It replaces `tools.umbrae.community.registerProfile` and
//! `registerBlocks`, which are deprecated and served as thin wrappers over
//! one entry until Umbrae's next minor release.
//!
//! Per entry, the app:
//! 1. checks it ([`check_entry`]): the entry ([`DelegationStatus::Invalid`]),
//!    the kind of space ([`delegation_kind`]) and whether it takes it from
//!    this caller (`NotWanted`), and whether the caller may delegate it or
//!    withdraw it (`Invalid`). It may also pre-check the token
//!    ([`token_matches`]); an app that doesn't answers what the host says;
//! 2. calls `com.atproto.space.authorizeSpaceSync` at the space's host with
//!    the token, a fresh credential key, its own client attestation where it
//!    has one, and its notification registration;
//! 3. on success, stores the credential: one per space, whoever delegated,
//!    the newest winning. For a profile or block space it syncs before
//!    answering `ok` ([`DelegationKind::syncs_before_ok`]); for the others it
//!    queues the sync;
//! 4. on failure, answers what the host said (`umbrae_sync::handoff_status`)
//!    and **never touches a copy it already holds**.
//!
//! **Dropping a held copy**, one rule for every kind:
//! - `SpaceDeleted` from the host, on a handoff or any sync: drop at once;
//! - a withdraw by the space's authority ([`Handoff::Withdraw`]): drop the
//!   copy and credential, and cancel any entry for the space still in
//!   flight, so a `pending` sync landing afterwards doesn't bring it back;
//! - after the authority's host changed, `SpaceNotFound` follows
//!   `umbrae_sync::missing_space`: unserved at once, dropped after 72 hours
//!   unless it answers again. A block list keeps applying until it's dropped,
//!   so a migration never unblocks;
//! - nothing else: a refused or spent token, a transport failure, or
//!   `SpaceNotFound` before any host change keeps what the app holds.
//!
//! The answer's `wanted` lists spaces the app wants a fresh token for from
//! this caller ([`wanted`]), and `callAgainBy` when to call again. A client
//! answers `wanted` only for spaces it would hand that app anyway: `wanted`
//! never widens what a client hands over.
//!
//! **A community app** takes only `profile` and `blocks`, and only from
//! accounts that are members of one of its communities
//! ([`community_app_takes`]). It keeps them only while the owner is a member,
//! and holds none after that until the next handoff. An app that is also the
//! owner's serving app keeps what it holds in that role.

use crate::space::ONLY_ME_SKEY;
use umbrae_core::tokens::{self, Expect, TokenKind};
use umbrae_core::uri::{is_valid_tid, SpaceRef};
pub use umbrae_lexicons::DelegationStatus;
use umbrae_lexicons::{
    is_community_skey, BLOCKS_SKEY, EVERYONE_SKEY, FOLLOWERS_SKEY, PROFILE_SKEY, SPACE_TYPE,
};

/// The most entries in one call. An empty list just polls `wanted`.
pub const MAX_ENTRIES: usize = 25;
/// The most spaces `wanted` lists.
pub const MAX_WANTED: usize = 25;

/// A space's kind, for the handoff: a `tools.umbrae.space` by key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DelegationKind {
    /// `profile`: from its authority, to the owner's serving apps and the app
    /// of each community the profile's audiences name.
    Profile,
    /// `blocks`: from its authority, to every app gating the owner's hidden
    /// content.
    Blocks,
    /// Only-me (`self`): from its authority, to the owner's own serving app
    /// only.
    OnlyMe,
    /// `followers`: from its authority or a reading member.
    Followers,
    /// A group (a TID key): from its authority or a reading member.
    Group,
    /// `everyone`: from its authority, or an account the space admits, which
    /// the host decides.
    Everyone,
    /// A community space (`c-…`): never by delegation; the community app
    /// reads it with its own attestation (`registerSpace`).
    Community,
    /// Any other space type or key (a private space, a labeler space, a list
    /// space): never by delegation.
    Other,
}

impl DelegationKind {
    /// Whether any app reads this kind by delegation. The rest are always
    /// `NotWanted`.
    pub fn by_delegation(self) -> bool {
        !matches!(self, DelegationKind::Community | DelegationKind::Other)
    }

    /// Whether the app syncs the space before answering `ok`: a profile or
    /// block space. Other kinds' syncs are queued.
    pub fn syncs_before_ok(self) -> bool {
        matches!(self, DelegationKind::Profile | DelegationKind::Blocks)
    }
}

/// The kind of `space`.
pub fn delegation_kind(space: &SpaceRef) -> DelegationKind {
    if space.space_type() != SPACE_TYPE {
        return DelegationKind::Other;
    }
    match space.skey() {
        PROFILE_SKEY => DelegationKind::Profile,
        BLOCKS_SKEY => DelegationKind::Blocks,
        ONLY_ME_SKEY => DelegationKind::OnlyMe,
        FOLLOWERS_SKEY => DelegationKind::Followers,
        EVERYONE_SKEY => DelegationKind::Everyone,
        k if is_community_skey(k) => DelegationKind::Community,
        k if is_valid_tid(k) => DelegationKind::Group,
        _ => DelegationKind::Other,
    }
}

/// Whether `caller` may delegate `space` of `kind`. `reading_member`: the
/// caller reads the group or followers space as a member, where the app
/// knows; an app that doesn't know passes `true`, and the host refuses a
/// non-member's token. The everyone space's admission is the host's to
/// decide, so the app lets any caller try.
pub fn may_delegate(
    kind: DelegationKind,
    caller: &str,
    space: &SpaceRef,
    reading_member: bool,
) -> bool {
    let authority = caller == space.authority();
    match kind {
        DelegationKind::Profile | DelegationKind::Blocks | DelegationKind::OnlyMe => authority,
        DelegationKind::Followers | DelegationKind::Group => authority || reading_member,
        DelegationKind::Everyone => true,
        DelegationKind::Community | DelegationKind::Other => false,
    }
}

/// Whether a community app takes a space of `kind` from a caller:
/// `profile` and `blocks`, from an account that is a member, reader or
/// writer, of one of its communities. An app that is also a serving app
/// takes the kinds it serves in that role too.
pub fn community_app_takes(kind: DelegationKind, member_of_any: bool) -> bool {
    member_of_any && matches!(kind, DelegationKind::Profile | DelegationKind::Blocks)
}

/// One `#entry` as it came in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    pub space: String,
    pub token: Option<String>,
    pub withdraw: Option<bool>,
}

/// What a checked entry asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handoff {
    /// Authorize with the token at the space's host.
    Authorize { space: SpaceRef, token: String },
    /// Drop the copy and credential, and cancel anything in flight for the
    /// space. Answered `withdrawn`, held or not.
    Withdraw { space: SpaceRef },
}

/// The entries one result each is given for: the first entry of each
/// distinct space, in input order. Later entries for a space are ignored.
pub fn fold_entries(entries: &[Entry]) -> Vec<&Entry> {
    let mut seen = std::collections::BTreeSet::new();
    entries
        .iter()
        .filter(|e| seen.insert(e.space.as_str()))
        .collect()
}

/// Check one entry from `caller`. `takes` says whether this app takes a
/// kind from this caller at all (a community app: [`community_app_takes`]);
/// `reading_member` whether the caller reads a group or followers space, as
/// for [`may_delegate`].
///
/// - `Invalid`: `space` isn't a strict `at:space` space URI (the legacy form
///   included), or the entry isn't exactly one of a non-empty `token` and
///   `withdraw: true`;
/// - `NotWanted`: a kind no app reads by delegation, or one this app doesn't
///   take from this caller;
/// - `Invalid`: a withdraw by anyone but the space's authority, or a token
///   from a caller who may not delegate this kind.
pub fn check_entry(
    caller: &str,
    entry: &Entry,
    takes: impl Fn(DelegationKind) -> bool,
    reading_member: impl FnOnce(&SpaceRef) -> bool,
) -> Result<Handoff, DelegationStatus> {
    let space = SpaceRef::parse(&entry.space).map_err(|_| DelegationStatus::Invalid)?;
    let withdraw = entry.withdraw == Some(true);
    let token = match (&entry.token, withdraw) {
        (Some(t), false) if !t.is_empty() => Some(t.clone()),
        (None, true) => None,
        _ => return Err(DelegationStatus::Invalid),
    };
    let kind = delegation_kind(&space);
    if !kind.by_delegation() || !takes(kind) {
        return Err(DelegationStatus::NotWanted);
    }
    match token {
        None if caller == space.authority() => Ok(Handoff::Withdraw { space }),
        None => Err(DelegationStatus::Invalid),
        Some(token) => {
            let member = reading_member(&space);
            if may_delegate(kind, caller, &space, member) {
                Ok(Handoff::Authorize { space, token })
            } else {
                Err(DelegationStatus::Invalid)
            }
        }
    }
}

/// The optional pre-check of a token, before using it: a delegation token
/// whose `iss` is the caller, whose `sub` is the space, and which hasn't
/// expired at `now` (Unix seconds). Signatures aren't checked here: the host
/// does that. `false` is `Invalid`. An app that skips this answers what the
/// host says instead (`refused`); clients act the same either way.
pub fn token_matches(token: &str, caller: &str, space: &SpaceRef, now: i64) -> bool {
    let Ok(parsed) = tokens::parse(TokenKind::Delegation, token) else {
        return false;
    };
    let sub = space.to_string();
    parsed.claims.iss == caller
        && tokens::check_claims(
            &parsed,
            now,
            &Expect {
                aud: None,
                sub: Some(&sub),
            },
        )
        .is_ok()
}

/// Whether a held credential is due for renewal: missing, expired, or
/// within the app's own `margin` (seconds) of expiry at `now`.
pub fn credential_due(expires_at: Option<i64>, now: i64, margin: i64) -> bool {
    expires_at.is_none_or(|e| e.saturating_sub(margin) <= now)
}

/// A space the app has held a copy of, through an earlier handoff, as a
/// candidate for `wanted` from one caller. The app lists only spaces of
/// kinds it takes, and never one it has never synced, so a missing space is
/// never asked for. For a profile, block or only-me space that's the
/// caller's own; for a group or followers space, anyone's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held<'a> {
    pub space: &'a SpaceRef,
    /// The caller may delegate it ([`may_delegate`]).
    pub caller_may_delegate: bool,
    /// The caller may read it now.
    pub caller_may_read: bool,
    /// When the app's credential for it expires (Unix seconds), if it holds
    /// one.
    pub credential_expires_at: Option<i64>,
    /// The app answered this caller `pending` or `unavailable` for it, and it
    /// hasn't landed.
    pub in_flight: bool,
}

/// `wanted` for one caller: the held spaces the caller may delegate and read
/// now, whose credential is due ([`credential_due`]) or that are in flight,
/// at most [`MAX_WANTED`], in the order given. It never lists a space the
/// caller can't read, and doesn't say who else delegated; an app may spread
/// its asks for a group across its members.
pub fn wanted<'a>(held: impl IntoIterator<Item = Held<'a>>, now: i64, margin: i64) -> Vec<String> {
    held.into_iter()
        .filter(|h| h.caller_may_delegate && h.caller_may_read)
        .filter(|h| h.in_flight || credential_due(h.credential_expires_at, now, margin))
        .map(|h| h.space.to_string())
        .take(MAX_WANTED)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{
        blocks_space, community_space, everyone_space, followers_space, group_space, only_me_space,
        private_space, profile_space,
    };
    use umbrae_core::tokens::{create_delegation_token, Signer};
    use umbrae_lexicons::CommunityRef;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const APP: &str = "did:web:app.example#umbrae_app";
    const GROUP: &str = "3mbbbbbbbbbb2";

    fn art() -> CommunityRef {
        CommunityRef::new(APP, "art").unwrap()
    }

    fn all(_: DelegationKind) -> bool {
        true
    }

    fn token(space: &SpaceRef) -> Entry {
        Entry {
            space: space.to_string(),
            token: Some("t".into()),
            withdraw: None,
        }
    }

    fn withdraw(space: &SpaceRef) -> Entry {
        Entry {
            space: space.to_string(),
            token: None,
            withdraw: Some(true),
        }
    }

    #[test]
    fn kinds_by_key() {
        use DelegationKind::*;
        let cases = [
            (profile_space(ALICE).unwrap(), Profile),
            (blocks_space(ALICE).unwrap(), Blocks),
            (only_me_space(ALICE).unwrap(), OnlyMe),
            (followers_space(ALICE).unwrap(), Followers),
            (group_space(ALICE, GROUP).unwrap(), Group),
            (everyone_space(ALICE).unwrap(), Everyone),
            (community_space(ALICE, &art()).unwrap(), Community),
            (private_space(ALICE).unwrap(), Other),
            (
                SpaceRef::new(ALICE, umbrae_lexicons::LIST_SPACE_TYPE, GROUP).unwrap(),
                Other,
            ),
            (
                SpaceRef::new(ALICE, umbrae_lexicons::LABELER_SPACE_TYPE, "self").unwrap(),
                Other,
            ),
            (SpaceRef::new(ALICE, SPACE_TYPE, "other").unwrap(), Other),
        ];
        for (space, kind) in cases {
            assert_eq!(delegation_kind(&space), kind, "{space}");
        }
        assert!(Profile.syncs_before_ok() && Blocks.syncs_before_ok());
        assert!(!Group.syncs_before_ok() && !OnlyMe.syncs_before_ok());
        assert!(!Community.by_delegation() && !Other.by_delegation());
    }

    #[test]
    fn who_may_delegate_what() {
        let check = |caller: &str, space: &SpaceRef, member: bool| {
            check_entry(caller, &token(space), all, |_| member)
        };
        // Profile, blocks and only-me: the authority alone.
        for s in [
            profile_space(ALICE).unwrap(),
            blocks_space(ALICE).unwrap(),
            only_me_space(ALICE).unwrap(),
        ] {
            assert!(matches!(
                check(ALICE, &s, false),
                Ok(Handoff::Authorize { .. })
            ));
            assert_eq!(check(BOB, &s, true), Err(DelegationStatus::Invalid), "{s}");
        }
        // A group or followers space: the authority or a reading member.
        for s in [
            group_space(ALICE, GROUP).unwrap(),
            followers_space(ALICE).unwrap(),
        ] {
            assert!(check(ALICE, &s, false).is_ok());
            assert!(check(BOB, &s, true).is_ok());
            assert_eq!(check(BOB, &s, false), Err(DelegationStatus::Invalid));
        }
        // Everyone: the host decides.
        assert!(check(BOB, &everyone_space(ALICE).unwrap(), false).is_ok());
        // A community space, a private space: notWanted, even from the
        // authority.
        for s in [
            community_space(ALICE, &art()).unwrap(),
            private_space(ALICE).unwrap(),
        ] {
            assert_eq!(check(ALICE, &s, true), Err(DelegationStatus::NotWanted));
        }
    }

    #[test]
    fn malformed_entries_are_invalid() {
        let s = blocks_space(ALICE).unwrap();
        let bad = [
            Entry {
                space: s.to_string(),
                token: Some("t".into()),
                withdraw: Some(true),
            },
            Entry {
                space: s.to_string(),
                ..Entry::default()
            },
            Entry {
                space: s.to_string(),
                token: None,
                withdraw: Some(false),
            },
            Entry {
                space: s.to_string(),
                token: Some(String::new()),
                withdraw: None,
            },
            Entry {
                space: format!("at://{ALICE}/space/{SPACE_TYPE}/blocks"),
                token: Some("t".into()),
                withdraw: None,
            },
            Entry {
                space: format!("{s}/{ALICE}/app.bsky.graph.block/3mbaaaaaaaaa2"),
                token: Some("t".into()),
                withdraw: None,
            },
        ];
        for e in &bad {
            assert_eq!(
                check_entry(ALICE, e, all, |_| true),
                Err(DelegationStatus::Invalid),
                "{e:?}"
            );
        }
        // A token with withdraw: false is a token.
        let e = Entry {
            withdraw: Some(false),
            ..token(&s)
        };
        assert!(check_entry(ALICE, &e, all, |_| true).is_ok());
    }

    #[test]
    fn withdraws_by_the_authority_only() {
        let s = blocks_space(ALICE).unwrap();
        assert_eq!(
            check_entry(ALICE, &withdraw(&s), all, |_| false),
            Ok(Handoff::Withdraw { space: s.clone() })
        );
        assert_eq!(
            check_entry(BOB, &withdraw(&s), all, |_| true),
            Err(DelegationStatus::Invalid)
        );
        // Even a reading member can't withdraw a group.
        let g = group_space(ALICE, GROUP).unwrap();
        assert_eq!(
            check_entry(BOB, &withdraw(&g), all, |_| true),
            Err(DelegationStatus::Invalid)
        );
    }

    #[test]
    fn community_apps_take_profile_and_blocks_from_members() {
        let takes = |member: bool| move |k| community_app_takes(k, member);
        let p = profile_space(ALICE).unwrap();
        let b = blocks_space(ALICE).unwrap();
        let g = group_space(ALICE, GROUP).unwrap();
        assert!(check_entry(ALICE, &token(&p), takes(true), |_| true).is_ok());
        assert!(check_entry(ALICE, &token(&b), takes(true), |_| true).is_ok());
        assert_eq!(
            check_entry(ALICE, &token(&g), takes(true), |_| true),
            Err(DelegationStatus::NotWanted)
        );
        // Not a member of any of its communities: notWanted, withdraws too.
        assert_eq!(
            check_entry(ALICE, &token(&b), takes(false), |_| true),
            Err(DelegationStatus::NotWanted)
        );
        assert_eq!(
            check_entry(ALICE, &withdraw(&b), takes(false), |_| true),
            Err(DelegationStatus::NotWanted)
        );
    }

    #[test]
    fn duplicates_fold_to_the_first() {
        let (a, b) = (blocks_space(ALICE).unwrap(), profile_space(ALICE).unwrap());
        let entries = [token(&a), withdraw(&b), withdraw(&a), token(&b), token(&a)];
        let folded = fold_entries(&entries);
        assert_eq!(folded.len(), 2);
        assert_eq!(folded[0], &entries[0]);
        assert_eq!(folded[1], &entries[1]);
        assert!(fold_entries(&[]).is_empty());
    }

    #[test]
    fn tokens_are_pre_checked_against_the_caller_and_space() {
        let signer = Signer::P256(p256::ecdsa::SigningKey::random(&mut rand_core::OsRng));
        let (b, p) = (blocks_space(ALICE).unwrap(), profile_space(ALICE).unwrap());
        let now = 1_733_100_000;
        let t = create_delegation_token(ALICE, &b, &signer, now);
        assert!(token_matches(&t, ALICE, &b, now));
        // Another caller, another space, expired, or not a token.
        assert!(!token_matches(&t, BOB, &b, now));
        assert!(!token_matches(&t, ALICE, &p, now));
        assert!(!token_matches(&t, ALICE, &b, now + 10 * 24 * 3600));
        assert!(!token_matches("not.a.token", ALICE, &b, now));
    }

    #[test]
    fn wanted_lists_due_readable_spaces_only() {
        let alpha = b"234567abcdefghijklmnopqrstuvwxyz";
        let spaces: Vec<SpaceRef> = (0..30)
            .map(|i| {
                let k = format!("3mbbbbbbbbb2{}", alpha[i] as char);
                group_space(ALICE, &k).unwrap()
            })
            .collect();
        let now = 1_000_000;
        let held = |i: usize, delegate: bool, read: bool, exp: Option<i64>, flight: bool| Held {
            space: &spaces[i],
            caller_may_delegate: delegate,
            caller_may_read: read,
            credential_expires_at: exp,
            in_flight: flight,
        };
        let w = wanted(
            [
                held(0, true, true, None, false),             // no credential: due
                held(1, true, true, Some(now + 10), false),   // within the margin
                held(2, true, true, Some(now + 1000), false), // fresh
                held(3, true, false, None, false),            // can't read now
                held(4, false, true, None, false),            // may not delegate
                held(5, true, true, Some(now + 1000), true),  // in flight
                held(6, true, true, Some(now - 1), false),    // expired
            ],
            now,
            60,
        );
        assert_eq!(w, [0, 1, 5, 6].map(|i| spaces[i].to_string()).to_vec());
        // At most 25.
        let many = wanted((0..30).map(|i| held(i, true, true, None, false)), now, 60);
        assert_eq!(many.len(), MAX_WANTED);
        assert!(credential_due(None, now, 0));
        assert!(!credential_due(Some(now + 1), now, 0));
        assert!(credential_due(Some(i64::MIN), now, i64::MAX));
    }
}
