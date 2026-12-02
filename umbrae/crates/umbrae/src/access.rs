//! Who may see what. The spec leaves this to the serving app ("Access
//! control in applications"): a syncer's credential lets it read the whole
//! space, and it decides per viewer what to show.
//!
//! - **The author** (the space authority) sees everything in their spaces.
//! - **A group** is visible to members with `read`, from the member list the
//!   PDS publishes into the authority's repo. That list is shown only to
//!   people who can see the space.
//! - **An everyone space** (a managedspace) is visible to the accounts its
//!   managing app says may read. The reader fills `members` from that app
//!   (or is that app): nothing is published in the space.
//! - **A community space** (one writer's space for a community) is read
//!   only by the community's app, which applies these rules for its
//!   viewers. It shows only with `community` set, a policy passing
//!   [`check_community_policy`] for it, and an authority who is a writer
//!   now. Its records count only when they're the authority's. The app
//!   fills `members` from its own table: the authority's role, and the
//!   viewers' (a reader reads, a writer reads and writes).
//! - **Only me** is visible to the author alone.
//! - **A record** shows only if its author is the authority or a member
//!   with `write` (a removed member's records drop out), and its author is
//!   active. In a community space, only the authority, while a writer.
//! - **Taken down:** a record in `taken_down` shows to nobody, its author
//!   included ([`crate::labeler::apply_takedowns`]).
//! - **Label writers** ([`is_label_writer`]) are whose in-space labels
//!   count. They're never members, and `is_writer` doesn't count them.
//! - **Always:** a block between viewer and authority or record author
//!   hides it; an inactive authority hides the whole space; a deleted space
//!   shows nothing; nobody signed out sees anything.
//! - **Fail closed:** `Unknown` from the consumer's oracles denies.
//!
//! A reader can't tell unreadable from missing: callers omit denied records
//! from lists and answer not-found for a single fetch.
//!
//! **Hidden blocks.** An owner keeps its hidden blocks in its block space
//! ([`crate::space::blocks_space`]) and hands that space to every app that
//! gates its hidden content: its serving apps, its private space's app, its
//! everyone space's managing app, and each community app it's a member of,
//! all through the delegation handoff ([`crate::handoff`]). Such an app
//! reads the list with [`hidden_blocks`] and folds it into
//! its [`ViewContext::blocked`]: the owner and each subject are blocked
//! either way. Every rule that denies on a block then denies, with no other
//! change: [`can_view_record`], [`can_view_space`], [`can_view_repost`],
//! bookmarks, feeds and list subscriptions; the profile, its status and its
//! pin; and [`crate::private::can_view_private`], so the private app's
//! `checkAccess` answers no `write`. An everyone space's managing app
//! answers `checkAccess` with nothing for the blocked account in the
//! owner's everyone space.
//!
//! A hidden block is never broadcast, but the two parties are told, as for
//! a public block. Where a block either way between the viewer and a post's
//! author or authority, hidden or public, is the only thing hiding it, the
//! app shows the block notice (`tools.umbrae.community.defs#blockedPost`):
//! [`crate::community::referenced_post`] and
//! [`crate::private::private_read`] answer `Blocked` when called with the
//! context that folds hidden blocks in. Where anything else hides it too,
//! they answer the placeholder or not found, so a block never reveals that a
//! removed author is behind it. Third parties see nothing new. A client
//! learns the hidden blocks between its viewer and others from
//! `tools.umbrae.actor.getRelationships` ([`hidden_relationship`]).
//! Moderation paths are untouched.

use crate::space::{
    check_community_policy, check_policy, is_community_space, is_managed, is_only_me,
};
use std::collections::{BTreeMap, BTreeSet};
use umbrae_core::drisl::Value;
use umbrae_core::policy::{
    record_key_to_did, MemberAccess, Policy, MEMBER_RECORD, POLICY_RECORD, POLICY_RECORD_RKEY,
};
use umbrae_core::uri::is_valid_tid;
use umbrae_core::uri::{SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    validate_record, CommunityRef, Record, BLOCKS_SKEY, FOLLOWERS_SKEY, PRIVATE_SPACE_TYPE,
    SPACE_TYPE,
};

type Map = BTreeMap<String, Value>;

/// A `tools.umbrae.space` whose key implies the personalspace policy:
/// only-me (`self`) and the block space (`blocks`).
fn personal_by_key(space: &SpaceRef) -> bool {
    space.space_type() == SPACE_TYPE && (is_only_me(space) || space.skey() == BLOCKS_SKEY)
}

/// An answer the consumer may not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

/// What the consumer knows about accounts and the social graph.
pub trait ViewContext {
    /// Whether the account is active (not deactivated, taken down or deleted).
    fn is_active(&self, did: &str) -> Tri;
    /// Whether either account blocks the other.
    fn blocked(&self, a: &str, b: &str) -> Tri;
}

/// A space's members: a group's, as published into the space, or a managed
/// space's, as its managing app answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members(BTreeMap<String, MemberAccess>);

impl Members {
    pub fn get(&self, did: &str) -> Option<MemberAccess> {
        self.0.get(did).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, MemberAccess)> {
        self.0.iter().map(|(d, a)| (d.as_str(), *a))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, did: &str, access: MemberAccess) {
        self.0.insert(did.to_owned(), access);
    }
}

/// What a reader holds for one space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceState {
    pub space: SpaceRef,
    /// `None` until the policy is known; then only the authority sees it.
    pub policy: Option<Policy>,
    pub members: Members,
    pub deleted: bool,
    /// For a community space: the community it maps to, set by the app
    /// from its own table. Without it, nobody but the authority sees the
    /// space.
    pub community: Option<CommunityRef>,
    /// Accounts whose in-space labels may count here ([`is_label_writer`]),
    /// never members. A community's app fills it with the community's named
    /// labeler; any reader of an everyone space, with the writer set minus
    /// the authority. A managing app keeps a writer here after a
    /// `removeWriter`, with its last-synced labels, until it syncs their
    /// deletion. Empty elsewhere.
    pub label_writers: BTreeSet<String>,
    /// Records taken down by `!takedown`, as `(author, collection, rkey)`.
    /// Filled by [`crate::labeler::apply_takedowns`].
    pub taken_down: BTreeSet<(String, String, String)>,
}

impl SpaceState {
    pub fn new(space: SpaceRef, policy: Option<Policy>) -> Self {
        Self {
            space,
            policy,
            members: Members::default(),
            deleted: false,
            community: None,
            label_writers: BTreeSet::new(),
            taken_down: BTreeSet::new(),
        }
    }

    /// Build the state from the records in the **authority's** repo in the
    /// space: the published policy (`com.atproto.space.policy`, rkey
    /// `self`) and member records (`com.atproto.memberspace.member`, rkey
    /// the member's DID). Other records are ignored, and so is a malformed
    /// entry, which leaves that DID out (fail closed).
    pub fn from_authority_records<'a>(
        space: SpaceRef,
        records: impl IntoIterator<Item = (&'a str, &'a str, &'a Map)>,
    ) -> Self {
        let mut state = Self::new(space, None);
        for (collection, rkey, value) in records {
            if collection == POLICY_RECORD && rkey == POLICY_RECORD_RKEY {
                state.policy = match value.get("policy") {
                    Some(Value::Map(p)) => Policy::from_map(p).ok(),
                    _ => None,
                };
            } else if collection == MEMBER_RECORD {
                if let Ok(a) = MemberAccess::from_record(value) {
                    state.members.insert(&record_key_to_did(rkey), a);
                }
            }
        }
        // A personalspace policy has no publishPolicy, so a host never
        // publishes it (the reference PDS sets it at createSpace and serves
        // it from getSpace only). For a space whose key implies it, only-me
        // and the block space, no record means the personal policy: the
        // strictest, so assuming it never widens access.
        if state.policy.is_none() && personal_by_key(&state.space) {
            state.policy = Some(Policy::Personal);
            state.members = Members::default();
        }
        state
    }

    fn authority(&self) -> &str {
        self.space.authority()
    }

    /// Whether a `!takedown` hides the record.
    pub fn is_taken_down(&self, uri: &SpaceRecordUri) -> bool {
        uri.space() == &self.space
            && self.taken_down.contains(&(
                uri.author().to_owned(),
                uri.collection().to_owned(),
                uri.rkey().to_owned(),
            ))
    }

    /// For a community space: the ref is set, the policy passes
    /// [`check_community_policy`] for it, and the authority is a writer.
    fn community_ok(&self) -> bool {
        match (&self.community, &self.policy) {
            (Some(c), Some(p)) => {
                check_community_policy(&self.space, c, p).is_ok()
                    && self.member(self.authority()).write
            }
            _ => false,
        }
    }

    fn member(&self, did: &str) -> MemberAccess {
        let none = MemberAccess {
            read: false,
            write: false,
        };
        match &self.policy {
            Some(Policy::Member(_) | Policy::Managed(_)) => self.members.get(did).unwrap_or(none),
            _ => none,
        }
    }
}

/// The accounts `space`'s owner blocks in hidden mode: the subjects of the
/// owner's valid `app.bsky.graph.block` records in its block space. `space`
/// must be a block space ([`crate::space::blocks_space`]); records of any
/// other space, by anyone but the owner, or that fail validation count for
/// nothing. Fold the result into [`ViewContext::blocked`], both ways.
pub fn hidden_blocks<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map)>,
) -> BTreeSet<String> {
    if space.space_type() != SPACE_TYPE || space.skey() != BLOCKS_SKEY {
        return BTreeSet::new();
    }
    records
        .into_iter()
        .filter(|(uri, _)| uri.space() == space && uri.author() == space.authority())
        .filter_map(|(uri, value)| match validate_record(uri, value) {
            Ok(Some(Record::Block(b))) => Some(b.subject),
            _ => None,
        })
        .collect()
}

/// The hidden blocks between a viewer and one account, as
/// `tools.umbrae.actor.getRelationships` answers them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HiddenRelationship {
    /// The account hidden-blocks the viewer.
    pub blocked_by: bool,
    /// The viewer hidden-blocks the account.
    pub blocking: bool,
}

/// What `getRelationships` answers `viewer` for `actor`, from the hidden
/// block lists the app holds: `held` maps each owner whose block space it
/// syncs to [`hidden_blocks`] of it. A list the app doesn't hold answers
/// false, and so does the viewer asking about itself. Only the viewer's own
/// relationships are ever answered, so nobody learns of a third party's
/// block.
pub fn hidden_relationship(
    viewer: &str,
    actor: &str,
    held: &BTreeMap<String, BTreeSet<String>>,
) -> HiddenRelationship {
    let blocks = |owner: &str, subject: &str| {
        owner != subject && held.get(owner).is_some_and(|s| s.contains(subject))
    };
    HiddenRelationship {
        blocked_by: blocks(actor, viewer),
        blocking: blocks(viewer, actor),
    }
}

/// Whether `viewer` may see the space at all.
pub fn can_view_space(viewer: Option<&str>, state: &SpaceState, ctx: &impl ViewContext) -> bool {
    let Some(viewer) = viewer else {
        return false;
    };
    let Some(policy) = &state.policy else {
        return false;
    };
    if state.deleted || ctx.is_active(state.authority()) != Tri::Yes {
        return false;
    }
    if viewer == state.authority() {
        return true;
    }
    check_policy(&state.space, policy).is_ok()
        && (!is_community_space(&state.space) || state.community_ok())
        && state.member(viewer).read
        && ctx.is_active(viewer) == Tri::Yes
        && ctx.blocked(viewer, state.authority()) == Tri::No
}

/// The member list, for someone who can see the space; `None` otherwise.
pub fn visible_members<'a>(
    viewer: Option<&str>,
    state: &'a SpaceState,
    ctx: &impl ViewContext,
) -> Option<&'a Members> {
    can_view_space(viewer, state, ctx).then_some(&state.members)
}

/// Whether a record's author counts as a writer in the space. In a
/// community space only the authority does, and only while the app says
/// it's a writer.
pub fn is_writer(author: &str, state: &SpaceState) -> bool {
    if is_community_space(&state.space) {
        return author == state.authority() && state.member(author).write;
    }
    author == state.authority() || state.member(author).write
}

/// Whether `author`'s in-space labels (`com.atproto.label.record`) may
/// count in the space; the reader's trust in that labeler decides the rest.
/// Never the authority, whose `!takedown` counts by its own rule
/// ([`crate::labeler::apply_takedowns`]).
/// - **A community or everyone space:** an account in `label_writers`.
/// - **A group or followers space:** a member with `write`. Umbrae never
///   lists a labeler there; one the owner adds is an ordinary member.
/// - **A private account's space:** an account in `label_writers`, which
///   its serving app fills with the writer set minus the authority.
/// - **Any other space:** nobody.
pub fn is_label_writer(author: &str, state: &SpaceState) -> bool {
    let space = &state.space;
    if author == space.authority() {
        return false;
    }
    let listed = state.label_writers.contains(author);
    match space.space_type() {
        SPACE_TYPE if is_managed(space) => listed,
        SPACE_TYPE if is_valid_tid(space.skey()) || space.skey() == FOLLOWERS_SKEY => {
            state.member(author).write
        }
        PRIVATE_SPACE_TYPE => listed,
        _ => false,
    }
}

/// Whether two states are spaces of one community: both community spaces
/// of the same type and key, mapped to the same ref, and each passing
/// [`check_community_policy`] for it. A lookalike naming another app fails.
pub fn in_same_community(a: &SpaceState, b: &SpaceState) -> bool {
    let (Some(ca), Some(cb)) = (&a.community, &b.community) else {
        return false;
    };
    let checks = |s: &SpaceState, c: &CommunityRef| {
        s.policy
            .as_ref()
            .is_some_and(|p| check_community_policy(&s.space, c, p).is_ok())
    };
    is_community_space(&a.space)
        && a.space.space_type() == b.space.space_type()
        && a.space.skey() == b.space.skey()
        && ca == cb
        && checks(a, ca)
        && checks(b, cb)
}

/// Whether `viewer` may see one record of the space.
pub fn can_view_record(
    viewer: Option<&str>,
    uri: &SpaceRecordUri,
    state: &SpaceState,
    ctx: &impl ViewContext,
) -> bool {
    let author = uri.author();
    uri.space() == &state.space
        && can_view_space(viewer, state, ctx)
        && is_writer(author, state)
        && !state.is_taken_down(uri)
        && ctx.is_active(author) == Tri::Yes
        && (viewer == Some(author) || viewer.is_some_and(|v| ctx.blocked(v, author) == Tri::No))
}

/// Whether `viewer` may post, reply or like in the space.
pub fn can_write(viewer: &str, state: &SpaceState, ctx: &impl ViewContext) -> bool {
    can_view_space(Some(viewer), state, ctx) && is_writer(viewer, state)
}

/// Whether `viewer` may see a bookmark: they may see the bookmark itself
/// (in its owner's only-me space, so only the owner) **and** the post it
/// points at, in that post's space. Without the post's state, no. A
/// bookmark anywhere but its author's own only-me space never shows.
pub fn can_view_bookmark(
    viewer: Option<&str>,
    bookmark: &SpaceRecordUri,
    only_me: &SpaceState,
    subject: &SpaceRecordUri,
    subject_space: Option<&SpaceState>,
    ctx: &impl ViewContext,
) -> bool {
    is_only_me(bookmark.space())
        && bookmark.author() == bookmark.space().authority()
        && can_view_record(viewer, bookmark, only_me, ctx)
        && subject_space.is_some_and(|s| can_view_record(viewer, subject, s, ctx))
}

/// Whether `viewer` may see a repost, given the repost's space state and
/// the reposted post's. Outside communities both are in the same space; in
/// a community, in two spaces of it ([`in_same_community`]). They may see
/// both. A repost naming a post anywhere else never shows.
pub fn can_view_repost(
    viewer: Option<&str>,
    repost: &SpaceRecordUri,
    repost_space: &SpaceState,
    subject: &SpaceRecordUri,
    subject_space: &SpaceState,
    ctx: &impl ViewContext,
) -> bool {
    let linked = if is_community_space(repost.space()) {
        in_same_community(repost_space, subject_space)
    } else {
        repost.space() == subject.space()
    };
    linked
        && can_view_record(viewer, repost, repost_space, ctx)
        && can_view_record(viewer, subject, subject_space, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{
        community_space, everyone_space, group_policy, group_space, managed_policy, only_me_policy,
        only_me_space,
    };
    use std::collections::BTreeSet;
    use umbrae_lexicons::POST;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const DAVE: &str = "did:plc:davedddddddddddddddddddddd";
    const SKEY: &str = "3mbbbbbbbbbb2";

    #[derive(Default)]
    struct Ctx {
        inactive: BTreeSet<&'static str>,
        unknown: BTreeSet<&'static str>,
        blocks: BTreeSet<(&'static str, &'static str)>,
        blocks_unknown: bool,
    }

    impl ViewContext for Ctx {
        fn is_active(&self, did: &str) -> Tri {
            if self.unknown.contains(did) {
                Tri::Unknown
            } else if self.inactive.contains(did) {
                Tri::No
            } else {
                Tri::Yes
            }
        }

        fn blocked(&self, a: &str, b: &str) -> Tri {
            if self.blocks_unknown {
                Tri::Unknown
            } else if self
                .blocks
                .iter()
                .any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a))
            {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }

    fn rw(read: bool, write: bool) -> MemberAccess {
        MemberAccess { read, write }
    }

    #[test]
    fn personal_spaces_need_no_policy_record() {
        let ctx = Ctx::default();
        let empty: Vec<(&str, &str, &Map)> = Vec::new();
        // Only-me and the block space: no record means personal, so the
        // owner sees them and nobody else does.
        for space in [
            only_me_space(ALICE).unwrap(),
            crate::space::blocks_space(ALICE).unwrap(),
        ] {
            let s = SpaceState::from_authority_records(space, empty.clone());
            assert_eq!(s.policy, Some(Policy::Personal));
            assert!(can_view_space(Some(ALICE), &s, &ctx));
            assert!(!can_view_space(Some(BOB), &s, &ctx));
        }
        // A group with no record still has no policy and shows to nobody.
        let g = SpaceState::from_authority_records(group_space(ALICE, SKEY).unwrap(), empty);
        assert_eq!(g.policy, None);
        assert!(!can_view_space(Some(ALICE), &g, &ctx));
        // A stray member record in only-me is dropped.
        let member: Map = BTreeMap::from([
            ("read".to_string(), Value::Bool(true)),
            ("write".to_string(), Value::Bool(true)),
        ]);
        let s = SpaceState::from_authority_records(
            only_me_space(ALICE).unwrap(),
            [(MEMBER_RECORD, BOB, &member)],
        );
        assert!(s.members.is_empty());
        assert!(!can_view_space(Some(BOB), &s, &ctx));
    }

    fn group() -> SpaceState {
        let mut s = SpaceState::new(group_space(ALICE, SKEY).unwrap(), Some(group_policy(None)));
        s.members.insert(BOB, rw(true, true));
        s.members.insert(DAVE, rw(true, false));
        s
    }

    fn post(author: &str) -> SpaceRecordUri {
        group().space.record(author, POST, "3mbaaaaaaaaa2").unwrap()
    }

    #[test]
    fn members_see_the_space_others_do_not() {
        let (s, c) = (group(), Ctx::default());
        assert!(can_view_space(Some(ALICE), &s, &c));
        assert!(can_view_space(Some(BOB), &s, &c));
        assert!(can_view_space(Some(DAVE), &s, &c));
        assert!(!can_view_space(Some(CAROL), &s, &c));
        assert!(!can_view_space(None, &s, &c));
    }

    #[test]
    fn member_list_only_for_those_inside() {
        let (s, c) = (group(), Ctx::default());
        let seen = visible_members(Some(BOB), &s, &c).unwrap();
        assert_eq!(seen.len(), 2);
        assert!(visible_members(Some(CAROL), &s, &c).is_none());
        assert!(visible_members(None, &s, &c).is_none());
    }

    #[test]
    fn only_me_is_only_me() {
        let s = SpaceState::new(only_me_space(ALICE).unwrap(), Some(only_me_policy()));
        let c = Ctx::default();
        assert!(can_view_space(Some(ALICE), &s, &c));
        assert!(!can_view_space(Some(BOB), &s, &c));
    }

    #[test]
    fn bookmarks_follow_their_owner_and_the_post() {
        let c = Ctx::default();
        let me = SpaceState::new(only_me_space(BOB).unwrap(), Some(only_me_policy()));
        let mark = me
            .space
            .record(BOB, umbrae_lexicons::BOOKMARK, "3mbaaaaaaaaa2")
            .unwrap();
        let g = group();
        let p = post(ALICE);
        // Bob bookmarked a post in a group he's in.
        assert!(can_view_bookmark(Some(BOB), &mark, &me, &p, Some(&g), &c));
        // Nobody else sees Bob's bookmarks, even a group member.
        assert!(!can_view_bookmark(
            Some(ALICE),
            &mark,
            &me,
            &p,
            Some(&g),
            &c
        ));
        assert!(!can_view_bookmark(None, &mark, &me, &p, Some(&g), &c));
        // Without the post's space state: hidden.
        assert!(!can_view_bookmark(Some(BOB), &mark, &me, &p, None, &c));
        // Once Bob leaves the group, his bookmark of its post hides too.
        let mut left = group();
        left.members = Members::default();
        assert!(!can_view_bookmark(
            Some(BOB),
            &mark,
            &me,
            &p,
            Some(&left),
            &c
        ));
        // A "bookmark" written into the group itself shows to nobody, even
        // when the caller didn't drop it at validation.
        let stray = g
            .space
            .record(BOB, umbrae_lexicons::BOOKMARK, "3mbaaaaaaaaa3")
            .unwrap();
        for viewer in [ALICE, BOB, DAVE] {
            assert!(!can_view_bookmark(
                Some(viewer),
                &stray,
                &g,
                &p,
                Some(&g),
                &c
            ));
        }
        // Nor one by someone else in Alice's key-self space, even if that
        // space was misconfigured as a memberspace with them writing.
        let mut odd = SpaceState::new(only_me_space(ALICE).unwrap(), Some(group_policy(None)));
        odd.members.insert(BOB, rw(true, true));
        let foreign = odd
            .space
            .record(BOB, umbrae_lexicons::BOOKMARK, "3mbaaaaaaaaa4")
            .unwrap();
        assert!(!can_view_bookmark(
            Some(ALICE),
            &foreign,
            &odd,
            &p,
            Some(&g),
            &c
        ));
    }

    #[test]
    fn reposts_follow_both_records() {
        let c = Ctx::default();
        let g = group();
        let p = post(ALICE);
        let rp = g
            .space
            .record(BOB, umbrae_lexicons::REPOST, "3mbaaaaaaaaa5")
            .unwrap();
        assert!(can_view_repost(Some(DAVE), &rp, &g, &p, &g, &c));
        let stranger = "did:plc:strangerssssssssssssssssss";
        assert!(!can_view_repost(Some(stranger), &rp, &g, &p, &g, &c));
        assert!(!can_view_repost(None, &rp, &g, &p, &g, &c));
        // Once the reposter leaves, their repost drops out.
        let mut left = group();
        left.members = Members::default();
        left.members.insert(DAVE, rw(true, false));
        assert!(!can_view_repost(Some(DAVE), &rp, &left, &p, &left, &c));
        // A repost whose subject is in another space never shows.
        let elsewhere = crate::space::group_space(ALICE, "3mbbbbbbbbbb3")
            .unwrap()
            .record(ALICE, umbrae_lexicons::POST, "3mbaaaaaaaaa2")
            .unwrap();
        assert!(!can_view_repost(Some(ALICE), &rp, &g, &elsewhere, &g, &c));
        // Nor with that space's own state: two groups aren't one.
        let mut other = SpaceState::new(elsewhere.space().clone(), Some(group_policy(None)));
        other.members.insert(BOB, rw(true, true));
        other.members.insert(DAVE, rw(true, false));
        assert!(can_view_record(Some(DAVE), &elsewhere, &other, &c));
        assert!(!can_view_repost(
            Some(DAVE),
            &rp,
            &g,
            &elsewhere,
            &other,
            &c
        ));
        // The repost still shows on its own, but the post it reposts
        // doesn't: its author left, or the viewer blocks them. Then the
        // repost hides too.
        let bobs = post(BOB);
        let arp = g
            .space
            .record(ALICE, umbrae_lexicons::REPOST, "3mbaaaaaaaaa6")
            .unwrap();
        assert!(can_view_repost(Some(DAVE), &arp, &g, &bobs, &g, &c));
        assert!(can_view_record(Some(DAVE), &arp, &left, &c));
        assert!(!can_view_repost(Some(DAVE), &arp, &left, &bobs, &left, &c));
        let blocks = Ctx {
            blocks: BTreeSet::from([(DAVE, BOB)]),
            ..Ctx::default()
        };
        assert!(can_view_record(Some(DAVE), &arp, &g, &blocks));
        assert!(!can_view_repost(Some(DAVE), &arp, &g, &bobs, &g, &blocks));
    }

    const APP: &str = "did:web:app.example#umbrae_app";

    fn art() -> CommunityRef {
        CommunityRef::new(APP, "art").unwrap()
    }

    /// `author`'s space for the art community, as its app holds it: the
    /// app's roles for `roles`, Alice and Bob writers and Dave a reader by
    /// default.
    fn community_space_of(author: &str, roles: &[(&str, MemberAccess)]) -> SpaceState {
        let mut s = SpaceState::new(
            community_space(author, &art()).unwrap(),
            Some(managed_policy(APP)),
        );
        s.community = Some(art());
        for (did, a) in [
            (ALICE, rw(true, true)),
            (BOB, rw(true, true)),
            (DAVE, rw(true, false)),
        ] {
            s.members.insert(did, a);
        }
        for (did, a) in roles {
            s.members.insert(did, *a);
        }
        s
    }

    #[test]
    fn community_spaces_count_only_their_writer_authority() {
        let c = Ctx::default();
        let alices = community_space_of(ALICE, &[]);
        let post =
            |s: &SpaceState, author: &str| s.space.record(author, POST, "3mbaaaaaaaaa2").unwrap();
        // Members, readers included, see Alice's posts; Carol doesn't.
        for v in [ALICE, BOB, DAVE] {
            assert!(
                can_view_record(Some(v), &post(&alices, ALICE), &alices, &c),
                "{v}"
            );
        }
        assert!(!can_view_space(Some(CAROL), &alices, &c));
        // A record by anyone else in Alice's space doesn't count, a writer's
        // included.
        for author in [BOB, DAVE, CAROL] {
            assert!(!is_writer(author, &alices));
            assert!(!can_view_record(
                Some(ALICE),
                &post(&alices, author),
                &alices,
                &c
            ));
        }
        assert!(!can_write(BOB, &alices, &c));
        // A reader's own space, a non-member's, and a removed writer's are
        // invisible to everyone else.
        let daves = community_space_of(DAVE, &[]);
        let carols = community_space_of(CAROL, &[]);
        let removed = community_space_of(ALICE, &[(ALICE, rw(false, false))]);
        for (s, author) in [(&daves, DAVE), (&carols, CAROL), (&removed, ALICE)] {
            for v in [ALICE, BOB, DAVE, CAROL]
                .into_iter()
                .filter(|v| *v != author)
            {
                assert!(!can_view_space(Some(v), s, &c), "{author} to {v}");
                assert!(!can_view_record(Some(v), &post(s, author), s, &c));
            }
            assert!(!is_writer(author, s));
        }
        // With no answer for the authority: not a member (fail closed).
        let mut unknown = community_space_of(ALICE, &[]);
        unknown.members = Members::default();
        unknown.members.insert(BOB, rw(true, true));
        assert!(!can_view_space(Some(BOB), &unknown, &c));
        // Bob's reply to Alice's post, in his own space, stays when she's
        // removed.
        let bobs = community_space_of(BOB, &[(ALICE, rw(false, false))]);
        assert!(can_view_record(Some(DAVE), &post(&bobs, BOB), &bobs, &c));
        // Current role: once Alice is a writer again, her posts show again.
        let back = community_space_of(ALICE, &[(ALICE, rw(true, true))]);
        assert!(can_view_record(Some(DAVE), &post(&back, ALICE), &back, &c));
    }

    #[test]
    fn a_community_space_needs_its_ref_and_policy() {
        let c = Ctx::default();
        let mut no_ref = community_space_of(ALICE, &[]);
        no_ref.community = None;
        assert!(can_view_space(Some(ALICE), &no_ref, &c));
        for v in [BOB, DAVE, CAROL] {
            assert!(!can_view_space(Some(v), &no_ref, &c), "{v}");
        }
        // Mapped to another community, or a policy naming another app.
        let mut other = community_space_of(ALICE, &[]);
        other.community = Some(CommunityRef::new(APP, "music").unwrap());
        assert!(!can_view_space(Some(BOB), &other, &c));
        let mut lookalike = community_space_of(ALICE, &[]);
        lookalike.policy = Some(managed_policy("did:web:other.example#umbrae_app"));
        assert!(!can_view_space(Some(BOB), &lookalike, &c));
    }

    #[test]
    fn everyone_spaces_keep_the_authority_shortcut() {
        let c = Ctx::default();
        let mut e = SpaceState::new(everyone_space(ALICE).unwrap(), Some(managed_policy(APP)));
        // The app answers for Bob, the viewer, and nothing for Alice.
        e.members.insert(BOB, rw(true, false));
        let post = e.space.record(ALICE, POST, "3mbaaaaaaaaa2").unwrap();
        assert!(is_writer(ALICE, &e));
        assert!(can_view_record(Some(BOB), &post, &e, &c));
        assert!(!can_view_record(Some(CAROL), &post, &e, &c));
    }

    #[test]
    fn community_reposts_cross_members_spaces() {
        let c = Ctx::default();
        let alices = community_space_of(ALICE, &[]);
        let bobs = community_space_of(BOB, &[]);
        let post = alices.space.record(ALICE, POST, "3mbaaaaaaaaa2").unwrap();
        let rp = bobs
            .space
            .record(BOB, umbrae_lexicons::REPOST, "3mbaaaaaaaaa5")
            .unwrap();
        assert!(can_view_repost(Some(DAVE), &rp, &bobs, &post, &alices, &c));
        assert!(!can_view_repost(
            Some(CAROL),
            &rp,
            &bobs,
            &post,
            &alices,
            &c
        ));
        // Its subject's state must be the subject's space.
        assert!(!can_view_repost(Some(DAVE), &rp, &bobs, &post, &bobs, &c));
        // A lookalike: Alice's space under the same key, naming another app.
        let mut lookalike = community_space_of(ALICE, &[]);
        lookalike.policy = Some(managed_policy("did:web:other.example#umbrae_app"));
        assert!(!in_same_community(&bobs, &lookalike));
        assert!(!can_view_repost(
            Some(DAVE),
            &rp,
            &bobs,
            &post,
            &lookalike,
            &c
        ));
        // Mapped to different communities: not one.
        let mut elsewhere = community_space_of(ALICE, &[]);
        elsewhere.community = Some(CommunityRef::new(APP, "music").unwrap());
        assert!(!can_view_repost(
            Some(DAVE),
            &rp,
            &bobs,
            &post,
            &elsewhere,
            &c
        ));
        // Alice removed: her post, and so the repost, drop out.
        let removed = community_space_of(ALICE, &[(ALICE, rw(false, false))]);
        assert!(!can_view_repost(
            Some(DAVE),
            &rp,
            &bobs,
            &post,
            &removed,
            &c
        ));
        assert!(can_view_record(Some(DAVE), &rp, &bobs, &c));
    }

    #[test]
    fn records_from_non_writers_drop_out() {
        let (s, c) = (group(), Ctx::default());
        assert!(can_view_record(Some(BOB), &post(ALICE), &s, &c));
        assert!(can_view_record(Some(DAVE), &post(BOB), &s, &c));
        // Dave can read but not write; Carol was never a member.
        assert!(!can_view_record(Some(BOB), &post(DAVE), &s, &c));
        assert!(!can_view_record(Some(ALICE), &post(CAROL), &s, &c));
        assert!(can_write(BOB, &s, &c));
        assert!(!can_write(DAVE, &s, &c));
        assert!(!can_write(CAROL, &s, &c));
    }

    #[test]
    fn blocks_and_inactive_accounts_hide() {
        let s = group();
        let c = Ctx {
            blocks: BTreeSet::from([(BOB, ALICE)]),
            ..Ctx::default()
        };
        assert!(!can_view_space(Some(BOB), &s, &c));
        let c = Ctx {
            blocks: BTreeSet::from([(DAVE, BOB)]),
            ..Ctx::default()
        };
        assert!(can_view_record(Some(DAVE), &post(ALICE), &s, &c));
        assert!(!can_view_record(Some(DAVE), &post(BOB), &s, &c));
        let c = Ctx {
            inactive: BTreeSet::from([ALICE]),
            ..Ctx::default()
        };
        assert!(!can_view_space(Some(ALICE), &s, &c));
        let c = Ctx {
            inactive: BTreeSet::from([BOB]),
            ..Ctx::default()
        };
        assert!(!can_view_record(Some(DAVE), &post(BOB), &s, &c));
    }

    #[test]
    fn unknown_denies() {
        let s = group();
        let c = Ctx {
            unknown: BTreeSet::from([ALICE]),
            ..Ctx::default()
        };
        assert!(!can_view_space(Some(BOB), &s, &c));
        let c = Ctx {
            blocks_unknown: true,
            ..Ctx::default()
        };
        assert!(!can_view_space(Some(BOB), &s, &c));
        // The authority still sees their own space without the graph.
        assert!(can_view_space(Some(ALICE), &s, &c));
        assert!(can_view_record(Some(ALICE), &post(ALICE), &s, &c));
    }

    #[test]
    fn misconfigured_unknown_or_deleted_spaces_show_nothing_to_others() {
        let c = Ctx::default();
        let mut s = group();
        s.policy = None;
        assert!(!can_view_space(Some(BOB), &s, &c));
        assert!(!can_view_space(Some(ALICE), &s, &c));
        let mut s = group();
        if let Some(Policy::Member(p)) = &mut s.policy {
            p.public_read = true;
        }
        assert!(!can_view_space(Some(BOB), &s, &c));
        let mut s = group();
        s.deleted = true;
        assert!(!can_view_space(Some(ALICE), &s, &c));
    }

    #[test]
    fn label_writers_by_space() {
        const LABELER: &str = "did:plc:labelerllllllllllllllll";
        let listed = |mut s: SpaceState| {
            s.label_writers.insert(LABELER.to_owned());
            s.label_writers.insert(ALICE.to_owned());
            s
        };
        // A community: only its named labeler, never a member or the
        // authority; and it isn't a writer or a member.
        let c = listed(community_space_of(ALICE, &[]));
        assert!(is_label_writer(LABELER, &c));
        assert!(!is_label_writer(BOB, &c) && !is_label_writer(ALICE, &c));
        assert!(!is_writer(LABELER, &c) && c.members.get(LABELER).is_none());
        assert!(!is_label_writer(LABELER, &community_space_of(ALICE, &[])));
        // Everyone: whoever the reader listed from the writer set.
        let e = listed(SpaceState::new(
            everyone_space(ALICE).unwrap(),
            Some(managed_policy(APP)),
        ));
        assert!(is_label_writer(LABELER, &e) && !is_label_writer(BOB, &e));
        assert!(!is_label_writer(ALICE, &e));
        // A group or followers space: a member with write, whatever's
        // listed; a reader or an outsider isn't.
        let g = listed(group());
        assert!(is_label_writer(BOB, &g));
        assert!(!is_label_writer(DAVE, &g) && !is_label_writer(LABELER, &g));
        assert!(!is_label_writer(ALICE, &g));
        let mut f = SpaceState::new(
            crate::space::followers_space(ALICE).unwrap(),
            Some(group_policy(None)),
        );
        f.members.insert(BOB, rw(true, true));
        assert!(is_label_writer(BOB, &f) && !is_label_writer(CAROL, &f));
        // Only-me, the profile, a list and a labeler space: nobody.
        let mut me = listed(SpaceState::new(
            only_me_space(ALICE).unwrap(),
            Some(only_me_policy()),
        ));
        me.members.insert(BOB, rw(true, true));
        let mut profile = listed(SpaceState::new(
            crate::space::profile_space(ALICE).unwrap(),
            Some(group_policy(None)),
        ));
        profile.members.insert(BOB, rw(true, true));
        let list = listed(SpaceState::new(
            crate::space::list_space(ALICE, SKEY).unwrap(),
            Some(crate::space::list_policy(None)),
        ));
        let labeler = listed(SpaceState::new(
            crate::labeler::labeler_space(ALICE).unwrap(),
            Some(crate::labeler::labeler_policy(vec![
                "https://a.example/c.json".into(),
            ])),
        ));
        for s in [&me, &profile, &list, &labeler] {
            assert!(!is_label_writer(LABELER, s) && !is_label_writer(BOB, s));
        }
        // A private account's space: whoever its app listed.
        let p = listed(SpaceState::new(
            crate::space::private_space(ALICE).unwrap(),
            Some(managed_policy(APP)),
        ));
        assert!(is_label_writer(LABELER, &p) && !is_label_writer(BOB, &p));
    }

    #[test]
    fn taken_down_records_show_to_nobody() {
        let c = Ctx::default();
        let mut s = group();
        let reply = post(BOB);
        s.taken_down
            .insert((BOB.into(), POST.into(), "3mbaaaaaaaaa2".into()));
        assert!(s.is_taken_down(&reply));
        for v in [ALICE, BOB, DAVE] {
            assert!(!can_view_record(Some(v), &reply, &s, &c), "{v}");
        }
        // The space and its other records are unaffected.
        assert!(can_view_space(Some(DAVE), &s, &c));
        assert!(can_view_record(Some(DAVE), &post(ALICE), &s, &c));
        // The same key in another space isn't taken down.
        let other = SpaceState::new(group_space(ALICE, "3mbbbbbbbbbb3").unwrap(), None);
        let elsewhere = other.space.record(BOB, POST, "3mbaaaaaaaaa2").unwrap();
        assert!(!s.is_taken_down(&elsewhere));
    }

    /// `inner`, with `owner`'s hidden blocks folded in, both ways.
    struct Folded<'a> {
        inner: &'a Ctx,
        owner: &'a str,
        hidden: &'a BTreeSet<String>,
    }

    impl ViewContext for Folded<'_> {
        fn is_active(&self, did: &str) -> Tri {
            self.inner.is_active(did)
        }
        fn blocked(&self, a: &str, b: &str) -> Tri {
            let hit = |x: &str, y: &str| x == self.owner && self.hidden.contains(y);
            if hit(a, b) || hit(b, a) {
                Tri::Yes
            } else {
                self.inner.blocked(a, b)
            }
        }
    }

    #[test]
    fn hidden_blocks_fold_into_blocked_and_deny() {
        use crate::space::blocks_space;
        use umbrae_lexicons::BSKY_BLOCK;
        let t = |s: &str| Value::Text(s.into());
        let block = |subject: &str| {
            Map::from([
                ("$type".to_string(), t(BSKY_BLOCK)),
                ("subject".to_string(), t(subject)),
                ("createdAt".to_string(), t("2025-01-28T10:00:00Z")),
            ])
        };
        let space = blocks_space(ALICE).unwrap();
        let mine = space.record(ALICE, BSKY_BLOCK, "3mbaaaaaaab22").unwrap();
        let bogus = space.record(ALICE, BSKY_BLOCK, "3mbaaaaaaab23").unwrap();
        let theirs = space.record(CAROL, BSKY_BLOCK, "3mbaaaaaaab24").unwrap();
        let elsewhere = only_me_space(ALICE)
            .unwrap()
            .record(ALICE, BSKY_BLOCK, "3mbaaaaaaab25")
            .unwrap();
        let (b, own, d) = (block(BOB), block(ALICE), block(DAVE));
        let records = [(&mine, &b), (&bogus, &own), (&theirs, &d), (&elsewhere, &d)];
        let hidden = hidden_blocks(&space, records);
        // Only Alice's own valid block, in her block space.
        assert_eq!(hidden, BTreeSet::from([BOB.to_string()]));
        assert!(hidden_blocks(&only_me_space(ALICE).unwrap(), records).is_empty());

        // Folded in, Bob is locked out of Alice's group and her posts in
        // it, and Alice of his; Dave isn't touched.
        let base = Ctx::default();
        let ctx = Folded {
            inner: &base,
            owner: ALICE,
            hidden: &hidden,
        };
        let g = group();
        assert!(can_view_space(Some(BOB), &g, &base));
        assert!(!can_view_space(Some(BOB), &g, &ctx));
        assert!(!can_view_record(Some(BOB), &post(ALICE), &g, &ctx));
        assert!(!can_view_record(Some(ALICE), &post(BOB), &g, &ctx));
        assert!(can_view_record(Some(DAVE), &post(ALICE), &g, &ctx));
        assert!(!can_write(BOB, &g, &ctx));

        // The private account.
        struct Approved;
        impl crate::private::PrivateInputs for Approved {
            fn approved_follower(&self, _: &str, _: &str) -> Tri {
                Tri::Yes
            }
            fn follows(&self, _: &str, _: &str) -> Tri {
                Tri::No
            }
            fn on_list(&self, _: &umbrae_lexicons::PublicUri, _: &str) -> Tri {
                Tri::No
            }
            fn list_blocked(&self, _: &str, _: &str) -> Tri {
                Tri::No
            }
        }
        use crate::private::can_view_private;
        assert!(can_view_private(Some(BOB), ALICE, None, &Approved, &base));
        assert!(!can_view_private(Some(BOB), ALICE, None, &Approved, &ctx));
        assert!(can_view_private(Some(DAVE), ALICE, None, &Approved, &ctx));

        // The two parties get the block notice, as for a public block, in
        // either direction: Bob, blocked, for Alice's post, and Alice, the
        // blocker, for his. Without the fold, both are visible.
        use crate::community::{referenced_post, ReferencedPost};
        let seen = |v: &str, a: &str, s: &SpaceState, folded: bool| {
            if folded {
                referenced_post(Some(v), &post(a), Some(s), &ctx)
            } else {
                referenced_post(Some(v), &post(a), Some(s), &base)
            }
        };
        assert_eq!(seen(BOB, ALICE, &g, true), ReferencedPost::Blocked);
        assert_eq!(seen(ALICE, BOB, &g, true), ReferencedPost::Blocked);
        assert_eq!(seen(BOB, ALICE, &g, false), ReferencedPost::Visible);
        assert_eq!(seen(ALICE, BOB, &g, false), ReferencedPost::Visible);
        // A third party sees nothing new.
        assert_eq!(seen(DAVE, ALICE, &g, true), ReferencedPost::Visible);
        assert_eq!(seen(DAVE, BOB, &g, true), ReferencedPost::Visible);
        // A block is never the notice where something else hides the post
        // too: Bob, removed from the group, is no longer a writer, so Alice
        // and Dave both get the placeholder for his post.
        let mut removed = group();
        removed.members = Members::default();
        removed.members.insert(DAVE, rw(true, false));
        assert_eq!(
            seen(ALICE, BOB, &removed, true),
            ReferencedPost::Unavailable
        );
        assert_eq!(seen(DAVE, BOB, &removed, true), ReferencedPost::Unavailable);
    }

    #[test]
    fn hidden_relationships_answer_only_the_viewer_both_ways() {
        let held = BTreeMap::from([(ALICE.to_string(), BTreeSet::from([BOB.to_string()]))]);
        let rel = |v, a| hidden_relationship(v, a, &held);
        let r = |blocked_by, blocking| HiddenRelationship {
            blocked_by,
            blocking,
        };
        // Bob learns Alice blocks him; Alice that she blocks Bob.
        assert_eq!(rel(BOB, ALICE), r(true, false));
        assert_eq!(rel(ALICE, BOB), r(false, true));
        // Nobody else learns of it, and nothing about lists not held.
        assert_eq!(rel(DAVE, ALICE), r(false, false));
        assert_eq!(rel(DAVE, BOB), r(false, false));
        assert_eq!(rel(CAROL, BOB), r(false, false));
        assert_eq!(rel(BOB, CAROL), r(false, false));
        assert_eq!(rel(ALICE, ALICE), r(false, false));
        // A list naming its own owner counts for nothing.
        let own = BTreeMap::from([(ALICE.to_string(), BTreeSet::from([ALICE.to_string()]))]);
        assert_eq!(hidden_relationship(ALICE, ALICE, &own), r(false, false));
    }

    #[test]
    fn state_from_published_records() {
        let space = group_space(ALICE, SKEY).unwrap();
        let policy = group_policy(None).policy_record();
        let bob = rw(true, true).to_record();
        let bad = Map::from([("read".to_string(), Value::Text("yes".into()))]);
        let post = Map::new();
        let records = [
            (POLICY_RECORD, POLICY_RECORD_RKEY, &policy),
            (MEMBER_RECORD, BOB, &bob),
            (MEMBER_RECORD, CAROL, &bad),
            (POST, "3mbaaaaaaaaa2", &post),
        ];
        let s = SpaceState::from_authority_records(space, records);
        assert_eq!(s.policy, Some(group_policy(None)));
        assert_eq!(s.members.get(BOB), Some(rw(true, true)));
        assert_eq!(s.members.get(CAROL), None);
        assert!(can_view_space(Some(BOB), &s, &Ctx::default()));
    }
}
