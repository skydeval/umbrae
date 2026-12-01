//! New-post notifications: reading the owner's choice in
//! `tools.umbrae.notificationPrefs`, and which posts it lets through.
//!
//! The record sits at `self` in the owner's only-me space. The owner's
//! serving app reads it there on the owner's delegation, as it reads
//! bookmarks and hidden follows, and notifies the owner of new top-level
//! posts by others:
//! - **`groups`:** in the groups and followers spaces the owner can read;
//! - **`all`:** those, plus community spaces. Only a community's own app
//!   reads its spaces, and only-me never goes to a community app, so this
//!   reaches the communities the serving app itself manages;
//! - **`off`,** a missing record or `newPosts`, or a value this version
//!   doesn't know: nothing.
//!
//! **No backfill.** Each version of the record takes effect at its
//! boundary (`updatedAt`, else `createdAt`), clamped by the app's own
//! sightings ([`PrefsHistory`]). A post notifies under the level in effect
//! at its time, `sort_at(createdAt, firstSeen)`
//! ([`crate::private::sort_at`]), so a change never rewrites what came
//! before it, and a moved or backdated post stays out.
//!
//! **Checked at read time** ([`new_post_shown`]): access, blocks either way,
//! takedowns, active authors and the mutes the app holds. The client applies
//! the mutes the app can't read.

use crate::access::{can_view_record, SpaceState, ViewContext};
use crate::private::parse_datetime_ms;
use umbrae_core::uri::{is_valid_tid, SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    is_community_skey, NotificationPrefs, Post, FOLLOWERS_SKEY, NEW_POSTS_ALL, NEW_POSTS_GROUPS,
    NEW_POSTS_OFF, POST, SPACE_TYPE,
};

/// The owner's choice for new posts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NewPosts {
    /// No new-post notifications.
    #[default]
    Off,
    /// Top-level posts in the groups and followers spaces the owner reads.
    Groups,
    /// [`NewPosts::Groups`], plus the owner's communities.
    All,
}

impl NewPosts {
    /// A `newPosts` value: absent or unknown is [`NewPosts::Off`].
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some(NEW_POSTS_GROUPS) => NewPosts::Groups,
            Some(NEW_POSTS_ALL) => NewPosts::All,
            _ => NewPosts::Off,
        }
    }

    /// The choice a validated record states; no record is [`NewPosts::Off`].
    pub fn from_prefs(prefs: Option<&NotificationPrefs>) -> Self {
        Self::parse(prefs.and_then(|p| p.new_posts.as_deref()))
    }

    /// The `newPosts` string.
    pub fn as_str(self) -> &'static str {
        match self {
            NewPosts::Off => NEW_POSTS_OFF,
            NewPosts::Groups => NEW_POSTS_GROUPS,
            NewPosts::All => NEW_POSTS_ALL,
        }
    }

    /// Whether this level covers posts in `space`, by its type and key:
    /// - `Groups`: a group (a TID key) or `followers`;
    /// - `All`: those, plus a community space (a `c-` key);
    /// - never only-me, the profile, the block space, `everyone`, or any
    ///   other space type (a list space, a private space).
    ///
    /// Whether the owner may read the space is [`new_post_shown`]'s check.
    pub fn covers(self, space: &SpaceRef) -> bool {
        if space.space_type() != SPACE_TYPE {
            return false;
        }
        let k = space.skey();
        let group = is_valid_tid(k) || k == FOLLOWERS_SKEY;
        match self {
            NewPosts::Off => false,
            NewPosts::Groups => group,
            NewPosts::All => group || is_community_skey(k),
        }
    }
}

/// A version's boundary, in Unix milliseconds: `updatedAt`, else
/// `createdAt`. `None` when it doesn't parse.
pub fn prefs_since_ms(prefs: &NotificationPrefs) -> Option<i64> {
    parse_datetime_ms(prefs.updated_at.as_deref().unwrap_or(&prefs.created_at))
}

/// The versions of one owner's record an app has seen: when each took
/// effect, and its level.
///
/// A version takes effect at its boundary ([`prefs_since_ms`]) when that
/// lies between the app's sighting of the version before it (or, for the
/// first, `start_ms`, when the app began reading the owner's only-me) and
/// the app's sighting of this one. Otherwise it takes effect at the app's
/// sighting of it:
/// - a boundary from before the previous sighting is stale (an old
///   `createdAt`, an `updatedAt` left unchanged), and the version can't
///   have been written then;
/// - a boundary after the sighting is a clock running ahead.
///
/// So a new app doesn't list everything since an old `createdAt`, and a
/// stale boundary never reaches back over an earlier version. A deletion
/// takes effect when the app sees it. A version at the level already in
/// effect changes nothing.
///
/// So widening adds the new category from then on, narrowing or turning
/// off stops new notifications and keeps the earlier ones, and nothing
/// from before the choice was set is ever notified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefsHistory {
    /// The app's latest sighting of a version, or `start_ms` before any.
    floor_ms: i64,
    versions: Vec<(i64, NewPosts)>,
}

impl PrefsHistory {
    /// An empty history: off until a version arrives.
    pub fn new(start_ms: i64) -> Self {
        Self {
            floor_ms: start_ms,
            versions: Vec::new(),
        }
    }

    /// A persisted history, as [`PrefsHistory::floor_ms`] and
    /// [`PrefsHistory::versions`] gave it. Sorted by effect; a version at
    /// the level before it is dropped, so it answers as the observed history
    /// did.
    pub fn from_versions(floor_ms: i64, mut versions: Vec<(i64, NewPosts)>) -> Self {
        versions.sort_by_key(|(at, _)| *at);
        let mut h = Self::new(floor_ms);
        for (at, level) in versions {
            h.push(at, level);
        }
        h
    }

    /// The versions in effect order: `(effective_ms, level)`.
    pub fn versions(&self) -> &[(i64, NewPosts)] {
        &self.versions
    }

    /// The earliest time the next version may take effect: the app's latest
    /// sighting of a version, or `start_ms` before any. Persist it with the
    /// versions.
    pub fn floor_ms(&self) -> i64 {
        self.floor_ms
    }

    /// The level in effect now.
    pub fn current(&self) -> NewPosts {
        self.versions.last().map_or(NewPosts::Off, |(_, l)| *l)
    }

    /// The level in effect at `t_ms`: the last version that took effect at
    /// or before it; off before the first.
    pub fn level_at(&self, t_ms: i64) -> NewPosts {
        self.versions
            .iter()
            .rev()
            .find(|(at, _)| *at <= t_ms)
            .map_or(NewPosts::Off, |(_, l)| *l)
    }

    /// The record as the app now holds it (`None` once deleted), first seen
    /// at `first_seen_ms` on the app's clock.
    pub fn observe(&mut self, prefs: Option<&NotificationPrefs>, first_seen_ms: i64) {
        let level = NewPosts::from_prefs(prefs);
        let at = match prefs.and_then(prefs_since_ms) {
            Some(stated) if (self.floor_ms..=first_seen_ms).contains(&stated) => stated,
            _ => first_seen_ms,
        };
        // Never before a version already in effect, even if the app's clock
        // stepped back.
        let at = self.versions.last().map_or(at, |(last, _)| at.max(*last));
        self.floor_ms = self.floor_ms.max(first_seen_ms);
        self.push(at, level);
    }

    fn push(&mut self, at: i64, level: NewPosts) {
        if level == self.current() {
            return;
        }
        // Two versions at one instant: the later one wins.
        if self.versions.last().is_some_and(|(last, _)| *last == at) {
            self.versions.pop();
            if level == self.current() {
                return;
            }
        }
        self.versions.push((at, level));
    }
}

/// Whether a post notifies `recipient` as a new post, checked at read time:
/// - `uri` is a `tools.umbrae.post`, and `post` (its validated value) has no
///   `reply`;
/// - its author isn't the recipient;
/// - `level`, the recipient's level in effect at the post's time
///   ([`PrefsHistory::level_at`] of `sort_at(createdAt, firstSeen)`),
///   covers its space;
/// - `muted` is false: the recipient doesn't mute the author by a mute the
///   app holds (its mute-action list subscriptions, after exemptions);
/// - [`can_view_record`] shows it to the recipient now: it may read the
///   space, the author is a current writer and active, the post isn't taken
///   down, and no block runs either way (fold in the blocks the app holds,
///   hidden and block-action subscriptions included).
///
/// Where the post already notifies the recipient for another reason, such
/// as a mention or a quote, the app shows that reason alone.
pub fn new_post_shown(
    recipient: &str,
    uri: &SpaceRecordUri,
    post: &Post,
    state: &SpaceState,
    ctx: &impl ViewContext,
    level: NewPosts,
    muted: bool,
) -> bool {
    uri.collection() == POST
        && post.reply.is_none()
        && uri.author() != recipient
        && level.covers(uri.space())
        && !muted
        && can_view_record(Some(recipient), uri, state, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Members, Tri};
    use crate::private::sort_at;
    use std::collections::BTreeMap;
    use umbrae_core::drisl::Value;
    use umbrae_core::policy::MemberAccess;
    use umbrae_lexicons::{validate_record, CommunityRef, Record, NOTIFICATION_PREFS};

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const GROUP_KEY: &str = "3mbbbbbbbbbb2";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    /// A validated record in Alice's only-me.
    fn prefs(new_posts: Option<&str>, created: &str, updated: Option<&str>) -> NotificationPrefs {
        let mut m = BTreeMap::from([
            ("$type".to_owned(), t(NOTIFICATION_PREFS)),
            ("createdAt".to_owned(), t(created)),
        ]);
        if let Some(n) = new_posts {
            m.insert("newPosts".into(), t(n));
        }
        if let Some(u) = updated {
            m.insert("updatedAt".into(), t(u));
        }
        let uri = SpaceRef::new(ALICE, SPACE_TYPE, "self")
            .unwrap()
            .record(ALICE, NOTIFICATION_PREFS, "self")
            .unwrap();
        match validate_record(&uri, &m) {
            Ok(Some(Record::NotificationPrefs(p))) => p,
            other => panic!("{other:?}"),
        }
    }

    fn ms(s: &str) -> i64 {
        parse_datetime_ms(s).unwrap()
    }

    #[test]
    fn values_map_and_unknown_is_off() {
        assert_eq!(NewPosts::parse(Some("groups")), NewPosts::Groups);
        assert_eq!(NewPosts::parse(Some("all")), NewPosts::All);
        assert_eq!(NewPosts::parse(Some("off")), NewPosts::Off);
        for unknown in [Some("following"), Some("GROUPS"), Some(""), None] {
            assert_eq!(NewPosts::parse(unknown), NewPosts::Off, "{unknown:?}");
        }
        assert_eq!(NewPosts::from_prefs(None), NewPosts::Off);
        let now = "2026-11-30T10:00:00Z";
        assert_eq!(
            NewPosts::from_prefs(Some(&prefs(None, now, None))),
            NewPosts::Off
        );
        assert_eq!(
            NewPosts::from_prefs(Some(&prefs(Some("all"), now, None))),
            NewPosts::All
        );
        assert_eq!(
            NewPosts::from_prefs(Some(&prefs(Some("weekly"), now, None))),
            NewPosts::Off
        );
        for l in [NewPosts::Off, NewPosts::Groups, NewPosts::All] {
            assert_eq!(NewPosts::parse(Some(l.as_str())), l);
        }
    }

    #[test]
    fn levels_cover_their_spaces_only() {
        let community = umbrae_lexicons::community_skey(
            &CommunityRef::new("did:web:app.example#umbrae_app", "art").unwrap(),
        );
        let sp = |skey: &str| SpaceRef::new(BOB, SPACE_TYPE, skey).unwrap();
        let (group, followers, comm) = (sp(GROUP_KEY), sp("followers"), sp(&community));
        assert!(NewPosts::Groups.covers(&group) && NewPosts::Groups.covers(&followers));
        assert!(!NewPosts::Groups.covers(&comm));
        assert!(NewPosts::All.covers(&group) && NewPosts::All.covers(&comm));
        for l in [NewPosts::Groups, NewPosts::All] {
            for other in ["self", "profile", "blocks", "everyone"] {
                assert!(!l.covers(&sp(other)), "{l:?} {other}");
            }
            for ty in [crate::PRIVATE_SPACE_TYPE, umbrae_lexicons::LIST_SPACE_TYPE] {
                assert!(
                    !l.covers(&SpaceRef::new(BOB, ty, GROUP_KEY).unwrap()),
                    "{ty}"
                );
            }
        }
        assert!(!NewPosts::Off.covers(&group));
    }

    #[test]
    fn the_boundary_is_updated_at_else_created_at() {
        let p = prefs(
            Some("groups"),
            "2026-11-01T00:00:00Z",
            Some("2026-11-20T00:00:00Z"),
        );
        assert_eq!(prefs_since_ms(&p), Some(ms("2026-11-20T00:00:00Z")));
        let p = prefs(Some("groups"), "2026-11-01T00:00:00Z", None);
        assert_eq!(prefs_since_ms(&p), Some(ms("2026-11-01T00:00:00Z")));
    }

    #[test]
    fn history_applies_the_level_in_effect_at_each_time() {
        let start = ms("2026-10-01T00:00:00Z");
        let nov1 = ms("2026-11-01T00:00:00Z");
        let nov20 = ms("2026-11-20T00:00:00Z");
        let mut h = PrefsHistory::new(start);
        assert_eq!(h.current(), NewPosts::Off);
        // groups on Nov 1, seen a minute later: in effect from Nov 1.
        h.observe(
            Some(&prefs(Some("groups"), "2026-11-01T00:00:00Z", None)),
            nov1 + 60_000,
        );
        assert_eq!(h.level_at(nov1 - 1), NewPosts::Off);
        assert_eq!(h.level_at(nov1), NewPosts::Groups);
        // all on Nov 20: the groups history before it stays.
        h.observe(
            Some(&prefs(
                Some("all"),
                "2026-11-01T00:00:00Z",
                Some("2026-11-20T00:00:00Z"),
            )),
            nov20 + 5_000,
        );
        assert_eq!(h.level_at(nov1 + 1), NewPosts::Groups);
        assert_eq!(h.level_at(nov20), NewPosts::All);
        // A rewrite at the same level changes no level.
        let before = h.versions().to_vec();
        h.observe(
            Some(&prefs(
                Some("all"),
                "2026-11-01T00:00:00Z",
                Some("2026-11-25T00:00:00Z"),
            )),
            ms("2026-11-25T00:00:01Z"),
        );
        assert_eq!(h.versions(), before);
        assert_eq!(h.floor_ms(), ms("2026-11-25T00:00:01Z"));
        // Deleted: off from the app's sighting; the earlier levels stay.
        let gone = ms("2026-11-26T00:00:00Z");
        h.observe(None, gone);
        assert_eq!(h.level_at(gone - 1), NewPosts::All);
        assert_eq!(h.level_at(gone), NewPosts::Off);
        assert_eq!(h.current(), NewPosts::Off);
        assert_eq!(
            h.versions(),
            [
                (nov1, NewPosts::Groups),
                (nov20, NewPosts::All),
                (gone, NewPosts::Off)
            ]
        );
    }

    #[test]
    fn history_clamps_stale_and_future_boundaries() {
        let start = ms("2026-11-10T00:00:00Z");
        let mut h = PrefsHistory::new(start);
        // A record from long before the app began reading only-me: in effect
        // from the app's sighting, not from its createdAt.
        h.observe(
            Some(&prefs(Some("groups"), "2025-01-01T00:00:00Z", None)),
            start + 1_000,
        );
        assert_eq!(h.level_at(start), NewPosts::Off);
        assert_eq!(h.level_at(start + 1_000), NewPosts::Groups);
        // Turned off at a believable time; then on again with no updatedAt
        // at all. The stale createdAt can't reach back over the off: the
        // new version takes effect at the app's sighting of it.
        let off_at = ms("2026-11-15T00:00:00Z");
        h.observe(
            Some(&prefs(
                Some("off"),
                "2025-01-01T00:00:00Z",
                Some("2026-11-15T00:00:00Z"),
            )),
            off_at + 2_000,
        );
        let on_seen = ms("2026-11-18T00:00:00Z");
        h.observe(
            Some(&prefs(Some("groups"), "2025-01-01T00:00:00Z", None)),
            on_seen,
        );
        assert_eq!(h.level_at(off_at - 1), NewPosts::Groups);
        assert_eq!(h.level_at(off_at), NewPosts::Off);
        assert_eq!(h.level_at(on_seen - 1), NewPosts::Off);
        assert_eq!(h.level_at(on_seen), NewPosts::Groups);
        // A boundary between the previous sighting and this one is kept as
        // stated, a few minutes before the app saw it.
        let mut k = PrefsHistory::new(start);
        k.observe(
            Some(&prefs(Some("groups"), "2026-11-12T00:00:00Z", None)),
            ms("2026-11-12T00:00:10Z"),
        );
        k.observe(
            Some(&prefs(
                Some("all"),
                "2026-11-12T00:00:00Z",
                Some("2026-11-13T00:00:00Z"),
            )),
            ms("2026-11-13T00:05:00Z"),
        );
        assert_eq!(
            k.versions(),
            [
                (ms("2026-11-12T00:00:00Z"), NewPosts::Groups),
                (ms("2026-11-13T00:00:00Z"), NewPosts::All)
            ]
        );
        // A clock running ahead: in effect at the app's sighting, not later.
        let seen = ms("2026-11-20T00:00:00Z");
        h.observe(
            Some(&prefs(
                Some("all"),
                "2025-01-01T00:00:00Z",
                Some("2026-11-21T00:00:00Z"),
            )),
            seen,
        );
        assert_eq!(h.level_at(seen), NewPosts::All);
        // Restored from its versions, it answers alike; a duplicate level
        // in the stored list is dropped.
        let mut stored = h.versions().to_vec();
        stored.insert(1, (stored[0].0 + 1, stored[0].1));
        stored.reverse();
        let r = PrefsHistory::from_versions(h.floor_ms(), stored);
        assert_eq!(r, h);
    }

    // ---- new_post_shown

    struct Ctx {
        blocked: Vec<(&'static str, &'static str)>,
    }

    impl ViewContext for Ctx {
        fn is_active(&self, _: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, a: &str, b: &str) -> Tri {
            if self
                .blocked
                .iter()
                .any(|(x, y)| (*x == a && *y == b) || (*x == b && *y == a))
            {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }

    fn open() -> Ctx {
        Ctx {
            blocked: Vec::new(),
        }
    }

    fn rw() -> MemberAccess {
        MemberAccess {
            read: true,
            write: true,
        }
    }

    /// Bob's group, with Alice and Carol as members.
    fn group() -> SpaceState {
        let space = crate::space::group_space(BOB, GROUP_KEY).unwrap();
        let mut s = SpaceState::new(space, Some(crate::space::group_policy(None)));
        let mut m = Members::default();
        m.insert(ALICE, rw());
        m.insert(CAROL, rw());
        s.members = m;
        s
    }

    fn post_value(reply_to: Option<&SpaceRecordUri>) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::from([
            ("$type".to_owned(), t(POST)),
            ("text".to_owned(), t("hello")),
            ("createdAt".to_owned(), t("2026-11-30T10:00:00Z")),
        ]);
        if let Some(parent) = reply_to {
            let cid = umbrae_core::Cid::for_drisl(b"parent").to_string();
            let r = Value::Map(BTreeMap::from([
                ("uri".to_owned(), t(&parent.to_string())),
                ("cid".to_owned(), t(&cid)),
            ]));
            m.insert(
                "reply".into(),
                Value::Map(BTreeMap::from([
                    ("root".to_owned(), r.clone()),
                    ("parent".to_owned(), r),
                ])),
            );
        }
        m
    }

    fn checked(uri: &SpaceRecordUri, v: &BTreeMap<String, Value>) -> Post {
        match validate_record(uri, v) {
            Ok(Some(Record::Post(p))) => *p,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn new_posts_follow_the_level_and_the_read_rules() {
        let g = group();
        let by = |author: &str, rkey: &str| g.space.record(author, POST, rkey).unwrap();
        let bobs = by(BOB, "3mbaaaaaaaaa2");
        let top = checked(&bobs, &post_value(None));
        let shown =
            |recipient: &str, uri: &SpaceRecordUri, post: &Post, level, muted, ctx: &Ctx| {
                new_post_shown(recipient, uri, post, &g, ctx, level, muted)
            };
        // Bob's top-level post reaches Alice at groups and all.
        assert!(shown(ALICE, &bobs, &top, NewPosts::Groups, false, &open()));
        assert!(shown(ALICE, &bobs, &top, NewPosts::All, false, &open()));
        // Not when off, not to Bob himself, not when muted.
        assert!(!shown(ALICE, &bobs, &top, NewPosts::Off, false, &open()));
        assert!(!shown(BOB, &bobs, &top, NewPosts::All, false, &open()));
        assert!(!shown(ALICE, &bobs, &top, NewPosts::All, true, &open()));
        // Carol's reply to it: never a new post.
        let carols = by(CAROL, "3mbaaaaaaaaa3");
        let reply = checked(&carols, &post_value(Some(&bobs)));
        assert!(reply.reply.is_some());
        assert!(!shown(
            ALICE,
            &carols,
            &reply,
            NewPosts::All,
            false,
            &open()
        ));
        // A block either way between Alice and the author hides it.
        for pair in [(ALICE, BOB), (BOB, ALICE)] {
            let ctx = Ctx {
                blocked: vec![pair],
            };
            assert!(!shown(ALICE, &bobs, &top, NewPosts::Groups, false, &ctx));
        }
        // Someone outside the group gets nothing at any level.
        let outsider = "did:plc:davedddddddddddddddddddd";
        assert!(!shown(outsider, &bobs, &top, NewPosts::All, false, &open()));
        // Removed from the group: access is checked at read time.
        let mut without = g.clone();
        let mut m = Members::default();
        m.insert(CAROL, rw());
        without.members = m;
        assert!(!new_post_shown(
            ALICE,
            &bobs,
            &top,
            &without,
            &open(),
            NewPosts::Groups,
            false
        ));
        // Taken down: shown to nobody.
        let mut down = g.clone();
        down.taken_down
            .insert((BOB.to_owned(), POST.to_owned(), bobs.rkey().to_owned()));
        assert!(!new_post_shown(
            ALICE,
            &bobs,
            &top,
            &down,
            &open(),
            NewPosts::Groups,
            false
        ));
        // Another collection in the space is never a new post.
        let like = g
            .space
            .record(BOB, umbrae_lexicons::LIKE, "3mbaaaaaaaaa4")
            .unwrap();
        assert!(!shown(ALICE, &like, &top, NewPosts::All, false, &open()));
    }

    #[test]
    fn a_post_counts_under_the_level_at_its_own_time() {
        let g = group();
        let bobs = g.space.record(BOB, POST, "3mbaaaaaaaaa2").unwrap();
        let top = checked(&bobs, &post_value(None));
        let set = ms("2026-11-30T10:00:30Z");
        let mut h = PrefsHistory::new(ms("2026-11-01T00:00:00Z"));
        h.observe(
            Some(&prefs(Some("groups"), "2026-11-30T10:00:30Z", None)),
            set + 1_000,
        );
        let level = |first_seen: i64| h.level_at(sort_at(&top.created_at, first_seen));
        // Written at 10:00:00, before the choice at 10:00:30: out, even
        // though the app first saw it later.
        assert_eq!(level(set + 60_000), NewPosts::Off);
        assert!(!new_post_shown(
            ALICE,
            &bobs,
            &top,
            &g,
            &open(),
            level(set + 60_000),
            false
        ));
        // The same post, had the choice come a minute earlier: in.
        let mut earlier = PrefsHistory::new(ms("2026-11-01T00:00:00Z"));
        earlier.observe(
            Some(&prefs(Some("groups"), "2026-11-30T09:59:00Z", None)),
            set,
        );
        let l = earlier.level_at(sort_at(&top.created_at, set + 60_000));
        assert_eq!(l, NewPosts::Groups);
        assert!(new_post_shown(ALICE, &bobs, &top, &g, &open(), l, false));
    }
}
