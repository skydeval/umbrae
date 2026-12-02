//! The hidden profile: one record, shown to the audiences it lists.
//!
//! An account keeps one `tools.umbrae.profile` at `self` in its profile
//! space (key `profile`). The space has no members, so only the owner and
//! the serving app it delegates to can read the record. The serving app
//! shows the profile, and serves its blobs, to anyone in a listed audience:
//! - **followers:** members of the owner's followers space;
//! - **a group:** members of one of the owner's groups;
//! - **a community:** its members, readers and writers, while the owner is
//!   still one. Only the community's own app serves this audience: it alone
//!   knows the membership ([`AudienceSource::community_member`]);
//! - **everyone:** anyone the serving app admits;
//! - **private:** whoever passes the owner's private-account rules. Only the
//!   serving app of the owner's private space serves this audience
//!   ([`AudienceSource::private_viewer`]).
//!
//! Every audience sees the same record, so an edit reaches all of them at
//! once. The audience list is for the owner and moderation only: a serving
//! app never returns it to anyone else. Others read the profile through
//! their serving app's `tools.umbrae.actor.getProfile` and
//! `getProfileBlob`. After every write to the profile space, the owner's
//! client hands the serving app a fresh delegation so it re-syncs.
//!
//! A profile's `pinnedPost` may name a public post, one of the owner's
//! hidden posts or one of its private posts. A reader shows it only to a
//! viewer who may see that post ([`can_view_pinned_post`]), and nothing in
//! its place otherwise. Pinning a post in a group shows the group's key to
//! every app that reads the profile, as the audience list does; the owner's
//! client says so.
//!
//! A community app gets the profile through the delegation handoff,
//! `tools.umbrae.space.putDelegations` ([`crate::handoff`]; the deprecated
//! `tools.umbrae.community.registerProfile` wraps it), which
//! the owner's client calls after every write to the profile space, at
//! every community app named in the audiences before or after the write,
//! and again after rejoining. A profile space limited by `allowedApps`
//! must list the app's `appClientId` first. The app keeps a profile only
//! while its owner is a member of one of its communities. Every app that
//! reads the profile reads the whole record, its audience list included:
//! the owner's client says so before the first community audience is
//! added.
//!
//! A legacy profile has one copy per audience. Read such copies with
//! [`crate::community::profile_for_viewer`], and only while the owner has
//! no profile space and has never deleted one. Migration lists
//! only the audiences whose copy matches the newest, and the owner
//! confirms before the copies are deleted.

use crate::access::{can_view_record, can_view_space, SpaceState, Tri, ViewContext};
use crate::community::Role;
use crate::space::{check_policy, followers_space};
use umbrae_core::cid::Cid;
use umbrae_core::uri::{SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    Audience, CommunityRef, Profile, Status, StrongRef, Target, BSKY_POST, BSKY_STATUS, POST,
    PRIVATE_SPACE_TYPE, PROFILE, PROFILE_SKEY, SELF_RKEY, STATUS_LIVE,
};

/// What a serving app knows about a profile's audiences.
pub trait AudienceSource {
    /// The state it holds for an audience space, if any. A space it
    /// doesn't hold grants nothing.
    fn state(&self, space: &SpaceRef) -> Option<&SpaceState>;
    /// Whether it admits `viewer`: the "everyone with Umbrae" audience.
    fn admits(&self, viewer: &str) -> bool;
    /// `did`'s role in `community`, from the app's own table. An app
    /// answers `None` for a community it doesn't keep, so there a community
    /// audience grants nothing.
    fn community_member(&self, community: &CommunityRef, did: &str) -> Option<Role> {
        let _ = (community, did);
        None
    }
    /// Whether `viewer` passes `owner`'s private-account rules
    /// ([`crate::private::can_view_private`]). Only the serving app of the
    /// owner's private space answers; any other app answers false, so there
    /// a private audience grants nothing.
    fn private_viewer(&self, owner: &str, viewer: &str) -> bool {
        let _ = (owner, viewer);
        false
    }
}

/// Whether `uri` is the owner's one profile, in a sound profile space: at
/// `self`, by the space's authority, the policy known and passing
/// [`check_policy`] (so the member list is published and nobody reads it
/// publicly), and the published member list empty. Then no member can
/// exist unseen.
fn is_sound(uri: &SpaceRecordUri, profile_space: &SpaceState) -> bool {
    let space = uri.space();
    space.skey() == PROFILE_SKEY
        && uri.collection() == PROFILE
        && uri.rkey() == SELF_RKEY
        && uri.author() == space.authority()
        && profile_space.space == *space
        && profile_space
            .policy
            .as_ref()
            .is_some_and(|p| check_policy(space, p).is_ok())
        && profile_space.members.is_empty()
}

/// Whether `viewer` may see the profile at `uri`. The owner may; anyone
/// else must be in a listed audience, active, and not blocking or blocked
/// by the owner. A profile space whose policy fails `check_policy` or that
/// has members, or a record that isn't the owner's profile, shows to
/// nobody, the owner included, so the owner's client notices and repairs
/// it.
pub fn can_view_profile(
    viewer: Option<&str>,
    uri: &SpaceRecordUri,
    profile: &Profile,
    profile_space: &SpaceState,
    audiences: &impl AudienceSource,
    ctx: &impl ViewContext,
) -> bool {
    let owner = uri.author();
    let (Some(viewer), Some(listed)) = (viewer, &profile.audiences) else {
        return false;
    };
    // The owner reads its own record; nobody else reads it directly.
    if !is_sound(uri, profile_space) || !can_view_record(Some(owner), uri, profile_space, ctx) {
        return false;
    }
    if viewer == owner {
        return true;
    }
    if ctx.is_active(viewer) != Tri::Yes || ctx.blocked(viewer, owner) != Tri::No {
        return false;
    }
    let member_of = |space: &SpaceRef| {
        audiences
            .state(space)
            .is_some_and(|s| s.space == *space && can_view_space(Some(viewer), s, ctx))
    };
    listed.iter().any(|a| match a {
        Audience::Followers => followers_space(owner).is_ok_and(|f| member_of(&f)),
        Audience::Group(g) => g.authority() == owner && member_of(g),
        Audience::Community(c) => {
            audiences.community_member(c, viewer).is_some()
                && audiences.community_member(c, owner).is_some()
        }
        Audience::Everyone => audiences.admits(viewer),
        Audience::Private => audiences.private_viewer(owner, viewer),
        _ => false,
    })
}

/// Whether `viewer` may see the owner's hidden status at `status_uri`:
/// it's the owner's `app.bsky.actor.status` at `self` in the same profile
/// space as the profile at `profile_uri`, the viewer may see that profile
/// ([`can_view_profile`]), its value is a known one
/// ([`umbrae_lexicons::STATUS_LIVE`]), and it's current at `now` (an atproto
/// datetime): before `createdAt` plus `durationMinutes`, or plus
/// `default_minutes`, the reader's own limit, without one. With no profile,
/// it shows to nobody.
#[allow(clippy::too_many_arguments)]
pub fn can_view_status(
    viewer: Option<&str>,
    status_uri: &SpaceRecordUri,
    status: &Status,
    profile_uri: &SpaceRecordUri,
    profile: &Profile,
    profile_space: &SpaceState,
    audiences: &impl AudienceSource,
    ctx: &impl ViewContext,
    now: &str,
    default_minutes: i64,
) -> bool {
    let current = match (unix_seconds(&status.created_at), unix_seconds(now)) {
        (Some(c), Some(n)) => {
            let minutes = status.duration_minutes.unwrap_or(default_minutes);
            n < c.saturating_add(minutes.saturating_mul(60))
        }
        _ => false,
    };
    status_uri.space() == profile_uri.space()
        && status_uri.author() == profile_uri.author()
        && status_uri.collection() == BSKY_STATUS
        && status_uri.rkey() == SELF_RKEY
        && status.status == STATUS_LIVE
        && current
        && can_view_profile(viewer, profile_uri, profile, profile_space, audiences, ctx)
}

/// Whether `viewer` may fetch blob `cid` of the owner's status: the status
/// refers to it and shows to them now ([`can_view_status`]).
/// [`can_view_profile_blob`] covers the profile's own blobs.
#[allow(clippy::too_many_arguments)]
pub fn can_view_status_blob(
    viewer: Option<&str>,
    cid: &Cid,
    status_uri: &SpaceRecordUri,
    status: &Status,
    profile_uri: &SpaceRecordUri,
    profile: &Profile,
    profile_space: &SpaceState,
    audiences: &impl AudienceSource,
    ctx: &impl ViewContext,
    now: &str,
    default_minutes: i64,
) -> bool {
    status.blobs().any(|b| b.cid == *cid)
        && can_view_status(
            viewer,
            status_uri,
            status,
            profile_uri,
            profile,
            profile_space,
            audiences,
            ctx,
            now,
            default_minutes,
        )
}

/// An atproto datetime as seconds since the Unix epoch, offset applied.
fn unix_seconds(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| {
        let part = s.get(r)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse::<i64>().ok())?
    };
    let (y, mo, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, mi, sec) = (n(11..13)?, n(14..16)?, n(17..19)?);
    // Days from the civil date (proleptic Gregorian).
    let (yy, mm) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut t = days * 86_400 + h * 3600 + mi * 60 + sec;
    let tail = s
        .get(19..)?
        .trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if tail != "Z" {
        let sign = match tail.as_bytes().first() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return None,
        };
        if tail.len() != 6 || tail.as_bytes()[3] != b':' {
            return None;
        }
        let oh = tail.get(1..3)?.parse::<i64>().ok()?;
        let om = tail.get(4..6)?.parse::<i64>().ok()?;
        t -= sign * (oh * 3600 + om * 60);
    }
    Some(t)
}

/// Where a profile's `pinnedPost` lives, as the reader resolved it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum PinnedState<'a> {
    /// A public post that isn't one of the owner's moved private posts.
    Public,
    /// The owner's `tools.umbrae.post` in one of its spaces, with that
    /// space's state, `None` when the reader doesn't hold it.
    Hidden(Option<&'a SpaceState>),
    /// The owner's post in its private space, named by either form:
    /// whether the viewer passes the owner's rules now
    /// ([`crate::private::can_view_private`]).
    Private { viewer_passes: bool },
}

/// Whether `viewer`, who may see `owner`'s profile ([`can_view_profile`]),
/// may also see its pinned post. A reader shows the pin only then, and
/// nothing in its place otherwise, so a pin never reveals a post to someone
/// who can't see it.
pub fn can_view_pinned_post(
    viewer: Option<&str>,
    owner: &str,
    pinned: &StrongRef,
    state: PinnedState<'_>,
    ctx: &impl ViewContext,
) -> bool {
    let Some(v) = viewer else {
        return false;
    };
    match (&pinned.target, state) {
        (Target::Public(p), PinnedState::Public) => p.collection == BSKY_POST,
        (Target::Hidden(u), PinnedState::Hidden(Some(s))) => {
            u.author() == owner
                && u.space().authority() == owner
                && u.collection() == POST
                && can_view_record(viewer, u, s, ctx)
        }
        (target, PinnedState::Private { viewer_passes }) => {
            let own_private = match target {
                Target::Public(p) => p.did == owner && p.collection == BSKY_POST,
                Target::Hidden(u) => {
                    u.space().space_type() == PRIVATE_SPACE_TYPE
                        && u.space().skey() == SELF_RKEY
                        && u.space().authority() == owner
                        && u.author() == owner
                        && u.collection() == BSKY_POST
                }
            };
            own_private && (v == owner || viewer_passes)
        }
        _ => false,
    }
}

/// Whether `viewer` may fetch blob `cid` of the profile: they may see the
/// profile, and the profile refers to the blob.
pub fn can_view_profile_blob(
    viewer: Option<&str>,
    cid: &Cid,
    uri: &SpaceRecordUri,
    profile: &Profile,
    profile_space: &SpaceState,
    audiences: &impl AudienceSource,
    ctx: &impl ViewContext,
) -> bool {
    profile.blobs().any(|b| b.cid == *cid)
        && can_view_profile(viewer, uri, profile, profile_space, audiences, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Tri;
    use crate::space::{group_policy, group_space, managed_policy, profile_space};
    use std::collections::BTreeMap;
    use umbrae_core::drisl::Value;
    use umbrae_core::policy::MemberAccess;
    use umbrae_lexicons::{
        validate_record, Record, AUDIENCE_COMMUNITY, AUDIENCE_EVERYONE, AUDIENCE_FOLLOWERS,
        AUDIENCE_GROUP, AUDIENCE_PRIVATE,
    };

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const DAN: &str = "did:plc:danddddddddddddddddddddd";
    const APP: &str = "did:web:app.example#umbrae_app";
    const GROUP: &str = "3mbbbbbbbbbb2";
    fn png() -> Cid {
        Cid::for_raw(b"avatar")
    }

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
                .any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a))
            {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }
    const OK: Ctx = Ctx {
        blocked: Vec::new(),
    };

    struct Source {
        states: Vec<SpaceState>,
        admitted: Vec<&'static str>,
        /// The communities this app keeps: (key, member, role).
        communities: Vec<(&'static str, &'static str, Role)>,
    }
    impl AudienceSource for Source {
        fn state(&self, space: &SpaceRef) -> Option<&SpaceState> {
            self.states.iter().find(|s| s.space == *space)
        }
        fn admits(&self, viewer: &str) -> bool {
            self.admitted.contains(&viewer)
        }
        fn community_member(&self, community: &CommunityRef, did: &str) -> Option<Role> {
            if community.app() != APP {
                return None;
            }
            self.communities
                .iter()
                .find(|(k, d, _)| *k == community.key() && *d == did)
                .map(|(_, _, r)| *r)
        }
    }

    /// An app that keeps no community, only the states and admissions.
    struct Plain(Source);
    impl AudienceSource for Plain {
        fn state(&self, space: &SpaceRef) -> Option<&SpaceState> {
            self.0.state(space)
        }
        fn admits(&self, viewer: &str) -> bool {
            self.0.admits(viewer)
        }
    }

    fn community(key: &str) -> Value {
        let r = BTreeMap::from([("app".to_string(), t(APP)), ("key".to_string(), t(key))]);
        Value::Map(BTreeMap::from([
            ("$type".to_string(), t(AUDIENCE_COMMUNITY)),
            ("community".to_string(), Value::Map(r)),
        ]))
    }

    fn rw() -> MemberAccess {
        MemberAccess {
            read: true,
            write: true,
        }
    }

    fn state(space: SpaceRef, policy: umbrae_core::policy::Policy, members: &[&str]) -> SpaceState {
        let mut s = SpaceState::new(space, Some(policy));
        for m in members {
            s.members.insert(m, rw());
        }
        s
    }

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn audience(ty: &str, space: Option<&SpaceRef>) -> Value {
        let mut m = BTreeMap::from([("$type".to_string(), t(ty))]);
        if let Some(s) = space {
            m.insert("space".into(), t(&s.to_string()));
        }
        Value::Map(m)
    }

    fn record(audiences: Vec<Value>) -> BTreeMap<String, Value> {
        let blob = Value::Map(BTreeMap::from([
            ("$type".to_string(), t("blob")),
            ("ref".to_string(), Value::Link(png())),
            ("mimeType".to_string(), t("image/png")),
            ("size".to_string(), Value::Integer(68)),
        ]));
        BTreeMap::from([
            ("$type".to_string(), t(PROFILE)),
            ("displayName".to_string(), t("Alice")),
            ("avatar".to_string(), blob),
            ("audiences".to_string(), Value::Array(audiences)),
            ("createdAt".to_string(), t("2025-01-27T00:00:00.000Z")),
        ])
    }

    fn uri() -> SpaceRecordUri {
        profile_space(ALICE)
            .unwrap()
            .record(ALICE, PROFILE, SELF_RKEY)
            .unwrap()
    }

    fn parse(m: &BTreeMap<String, Value>) -> Profile {
        match validate_record(&uri(), m) {
            Ok(Some(Record::Profile(p))) => *p,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn each_audience_sees_the_one_profile() {
        let group = group_space(ALICE, GROUP).unwrap();
        let followers = followers_space(ALICE).unwrap();
        let p = parse(&record(vec![
            audience(AUDIENCE_GROUP, Some(&group)),
            community("art"),
        ]));
        assert_eq!(
            p.audiences.as_ref().unwrap()[1],
            Audience::Community(CommunityRef::new(APP, "art").unwrap())
        );
        let home = state(profile_space(ALICE).unwrap(), group_policy(None), &[]);
        let src = Source {
            states: vec![
                state(group.clone(), group_policy(None), &[BOB]),
                state(followers, group_policy(None), &[DAN]),
            ],
            admitted: vec![BOB, CAROL, DAN],
            communities: vec![("art", ALICE, Role::Writer), ("art", CAROL, Role::Reader)],
        };
        let sees = |v| can_view_profile(Some(v), &uri(), &p, &home, &src, &OK);
        assert!(sees(ALICE), "the owner");
        assert!(sees(BOB), "a group member");
        assert!(sees(CAROL), "a community member, a reader");
        assert!(!sees(DAN), "a follower, when followers aren't listed");
        assert!(!can_view_profile(None, &uri(), &p, &home, &src, &OK));

        // The same CID for everyone who may see it; nobody else.
        let cid = png();
        let blob = |v| can_view_profile_blob(Some(v), &cid, &uri(), &p, &home, &src, &OK);
        assert!(blob(BOB) && blob(CAROL) && !blob(DAN));
        let other = Cid::for_raw(b"banner");
        assert!(!can_view_profile_blob(
            Some(BOB),
            &other,
            &uri(),
            &p,
            &home,
            &src,
            &OK
        ));

        // Blocks cut either way.
        let blocked = Ctx {
            blocked: vec![(ALICE, BOB)],
        };
        assert!(!can_view_profile(
            Some(BOB),
            &uri(),
            &p,
            &home,
            &src,
            &blocked
        ));
    }

    #[test]
    fn followers_everyone_and_leaving_a_community() {
        let home = state(profile_space(ALICE).unwrap(), group_policy(None), &[]);
        let followers = state(followers_space(ALICE).unwrap(), group_policy(None), &[DAN]);
        let p = parse(&record(vec![
            audience(AUDIENCE_FOLLOWERS, None),
            community("art"),
        ]));
        let members = |owner_in: bool| {
            let mut c = vec![("art", CAROL, Role::Writer), ("music", ALICE, Role::Writer)];
            if owner_in {
                c.push(("art", ALICE, Role::Reader));
            }
            Source {
                states: vec![followers.clone()],
                admitted: vec![],
                communities: c,
            }
        };
        // A reader owner still counts as a member.
        assert!(can_view_profile(
            Some(CAROL),
            &uri(),
            &p,
            &home,
            &members(true),
            &OK
        ));
        // Alice left the community: its members no longer see her profile,
        // though she's still in another community at this app.
        let src = members(false);
        assert!(can_view_profile(Some(DAN), &uri(), &p, &home, &src, &OK));
        assert!(!can_view_profile(Some(CAROL), &uri(), &p, &home, &src, &OK));
        // An app that doesn't keep the community: the audience grants nothing.
        let plain = Plain(members(true));
        assert!(plain
            .community_member(&CommunityRef::new(APP, "art").unwrap(), CAROL)
            .is_none());
        assert!(!can_view_profile(
            Some(CAROL),
            &uri(),
            &p,
            &home,
            &plain,
            &OK
        ));
        assert!(can_view_profile(Some(DAN), &uri(), &p, &home, &plain, &OK));
        // Nor one keeping a community of the same key at another app.
        let elsewhere = BTreeMap::from([
            ("app".to_string(), t("did:web:other.example#umbrae_app")),
            ("key".to_string(), t("art")),
        ]);
        let mut a = BTreeMap::from([("$type".to_string(), t(AUDIENCE_COMMUNITY))]);
        a.insert("community".into(), Value::Map(elsewhere));
        let other = parse(&record(vec![Value::Map(a)]));
        assert!(!can_view_profile(
            Some(CAROL),
            &uri(),
            &other,
            &home,
            &members(true),
            &OK
        ));

        let everyone = parse(&record(vec![audience(AUDIENCE_EVERYONE, None)]));
        let src = Source {
            states: vec![],
            admitted: vec![BOB],
            communities: vec![],
        };
        assert!(can_view_profile(
            Some(BOB),
            &uri(),
            &everyone,
            &home,
            &src,
            &OK
        ));
        assert!(!can_view_profile(
            Some(CAROL),
            &uri(),
            &everyone,
            &home,
            &src,
            &OK
        ));

        // No audiences: the owner alone.
        let none = parse(&record(vec![]));
        let src = Source {
            states: vec![followers],
            admitted: vec![DAN],
            communities: vec![],
        };
        assert!(can_view_profile(
            Some(ALICE),
            &uri(),
            &none,
            &home,
            &src,
            &OK
        ));
        assert!(!can_view_profile(
            Some(DAN),
            &uri(),
            &none,
            &home,
            &src,
            &OK
        ));
    }

    /// The serving app of Alice's private space: these viewers pass her
    /// rules.
    struct PrivateApp(Source, Vec<&'static str>);
    impl AudienceSource for PrivateApp {
        fn state(&self, space: &SpaceRef) -> Option<&SpaceState> {
            self.0.state(space)
        }
        fn admits(&self, viewer: &str) -> bool {
            self.0.admits(viewer)
        }
        fn private_viewer(&self, owner: &str, viewer: &str) -> bool {
            owner == ALICE && self.1.contains(&viewer)
        }
    }

    #[test]
    fn the_private_audience() {
        let home = state(profile_space(ALICE).unwrap(), group_policy(None), &[]);
        let p = parse(&record(vec![audience(AUDIENCE_PRIVATE, None)]));
        assert_eq!(p.audiences, Some(vec![Audience::Private]));
        let source = || Source {
            states: vec![],
            admitted: vec![BOB, CAROL],
            communities: vec![],
        };
        let app = PrivateApp(source(), vec![BOB]);
        assert!(can_view_profile(Some(ALICE), &uri(), &p, &home, &app, &OK));
        assert!(can_view_profile(Some(BOB), &uri(), &p, &home, &app, &OK));
        assert!(!can_view_profile(Some(CAROL), &uri(), &p, &home, &app, &OK));
        let cid = png();
        assert!(can_view_profile_blob(
            Some(BOB),
            &cid,
            &uri(),
            &p,
            &home,
            &app,
            &OK
        ));
        // Blocks still cut.
        let blocked = Ctx {
            blocked: vec![(ALICE, BOB)],
        };
        assert!(!can_view_profile(
            Some(BOB),
            &uri(),
            &p,
            &home,
            &app,
            &blocked
        ));
        // Any other app: the default answers false, so nobody but the owner.
        let other = Plain(source());
        assert!(!other.private_viewer(ALICE, BOB));
        assert!(!can_view_profile(Some(BOB), &uri(), &p, &home, &other, &OK));
        assert!(can_view_profile(
            Some(ALICE),
            &uri(),
            &p,
            &home,
            &other,
            &OK
        ));
        // A duplicate refuses, as for every audience.
        let dup = record(vec![
            audience(AUDIENCE_PRIVATE, None),
            audience(AUDIENCE_PRIVATE, None),
        ]);
        assert!(validate_record(&uri(), &dup).is_err());
    }

    fn status_of(extra: &[(&str, Value)]) -> (SpaceRecordUri, Status) {
        let uri = profile_space(ALICE)
            .unwrap()
            .record(ALICE, BSKY_STATUS, SELF_RKEY)
            .unwrap();
        let thumb = Value::Map(BTreeMap::from([
            ("$type".to_string(), t("blob")),
            ("ref".to_string(), Value::Link(Cid::for_raw(b"thumb"))),
            ("mimeType".to_string(), t("image/png")),
            ("size".to_string(), Value::Integer(10)),
        ]));
        let mut m = BTreeMap::from([
            ("$type".to_string(), t(BSKY_STATUS)),
            ("status".to_string(), t(STATUS_LIVE)),
            ("createdAt".to_string(), t("2025-01-28T10:00:00.000Z")),
            (
                "embed".to_string(),
                Value::Map(BTreeMap::from([
                    ("$type".to_string(), t("app.bsky.embed.external")),
                    (
                        "external".to_string(),
                        Value::Map(BTreeMap::from([
                            ("uri".to_string(), t("https://example.com/live")),
                            ("title".to_string(), t("live")),
                            ("description".to_string(), t("")),
                            ("thumb".to_string(), thumb),
                        ])),
                    ),
                ])),
            ),
        ]);
        m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
        match validate_record(&uri, &m) {
            Ok(Some(Record::Status(s))) => (uri, *s),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_status_shows_exactly_where_the_profile_does_until_it_ends() {
        let followers = state(followers_space(ALICE).unwrap(), group_policy(None), &[BOB]);
        let home = state(profile_space(ALICE).unwrap(), group_policy(None), &[]);
        let p = parse(&record(vec![audience(AUDIENCE_FOLLOWERS, None)]));
        let src = Source {
            states: vec![followers],
            admitted: vec![],
            communities: vec![],
        };
        let (su, s) = status_of(&[("durationMinutes", Value::Integer(60))]);
        let at = |v: &str, now: &str, s: &Status, ctx: &Ctx| {
            can_view_status(Some(v), &su, s, &uri(), &p, &home, &src, ctx, now, 240)
        };
        let soon = "2025-01-28T10:59:59Z";
        // A follower sees it while it's current; Carol, outside the
        // profile's audiences, never; blocks cut, as for the profile.
        assert!(at(BOB, soon, &s, &OK));
        assert!(at(ALICE, soon, &s, &OK));
        assert!(!at(CAROL, soon, &s, &OK));
        let blocked = Ctx {
            blocked: vec![(ALICE, BOB)],
        };
        assert!(!at(BOB, soon, &s, &blocked));
        // After its duration it isn't shown; an offset is honored.
        assert!(!at(BOB, "2025-01-28T11:00:00Z", &s, &OK));
        assert!(at(BOB, "2025-01-28T12:59:00+02:00", &s, &OK));
        assert!(!at(BOB, "2025-01-28T13:00:00+02:00", &s, &OK));
        // Without a duration, the reader's own limit (240 minutes here).
        let (_, open) = status_of(&[]);
        assert!(at(BOB, "2025-01-28T13:59:00Z", &open, &OK));
        assert!(!at(BOB, "2025-01-28T14:00:00Z", &open, &OK));
        // An unrecognised value shows nothing.
        let (_, odd) = status_of(&[("status", t("app.bsky.actor.status#away"))]);
        assert!(!at(BOB, soon, &odd, &OK));
        // A malformed clock shows nothing.
        assert!(!at(BOB, "soon", &s, &OK));
        // Its thumb follows it; another CID never.
        let thumb = Cid::for_raw(b"thumb");
        let blob = |v: &str, now: &str, cid: &Cid| {
            can_view_status_blob(
                Some(v),
                cid,
                &su,
                &s,
                &uri(),
                &p,
                &home,
                &src,
                &OK,
                now,
                240,
            )
        };
        assert!(blob(BOB, soon, &thumb));
        assert!(!blob(BOB, "2025-01-28T11:00:00Z", &thumb));
        assert!(!blob(CAROL, soon, &thumb));
        assert!(!blob(BOB, soon, &png()));
        // The profile's own blob check doesn't serve the status thumb.
        assert!(!can_view_profile_blob(
            Some(BOB),
            &thumb,
            &uri(),
            &p,
            &home,
            &src,
            &OK
        ));
        // A status at a key that isn't the profile's own, or no profile
        // space that passes, shows to nobody.
        let leaky = state(profile_space(ALICE).unwrap(), group_policy(None), &[BOB]);
        assert!(!can_view_status(
            Some(BOB),
            &su,
            &s,
            &uri(),
            &p,
            &leaky,
            &src,
            &OK,
            soon,
            240
        ));
        let elsewhere = followers_space(ALICE)
            .unwrap()
            .record(ALICE, BSKY_STATUS, SELF_RKEY)
            .unwrap();
        assert!(!can_view_status(
            Some(BOB),
            &elsewhere,
            &s,
            &uri(),
            &p,
            &home,
            &src,
            &OK,
            soon,
            240
        ));
    }

    #[test]
    fn datetimes_to_seconds() {
        assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_seconds("2000-03-01T00:00:00.5Z"), Some(951_868_800));
        assert_eq!(unix_seconds("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(unix_seconds("1969-12-31T23:00:00-01:00"), Some(0));
        for bad in [
            "",
            "2025-01-28",
            "2025-01-28T10:00:00",
            "2025-01-28T10:00:00+0100",
            "2025-1x-28T10:00:00Z",
        ] {
            assert_eq!(unix_seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_pinned_post_shows_only_to_viewers_who_may_see_it() {
        let group = group_space(ALICE, GROUP).unwrap();
        let in_group = state(group.clone(), group_policy(None), &[BOB]);
        let cid = Cid::for_drisl(b"post").to_string();
        let pin = |uri: String| {
            let mut m = record(vec![
                audience(AUDIENCE_GROUP, Some(&group)),
                audience(AUDIENCE_EVERYONE, None),
            ]);
            m.insert(
                "pinnedPost".into(),
                Value::Map(BTreeMap::from([
                    ("uri".to_string(), t(&uri)),
                    ("cid".to_string(), t(&cid)),
                ])),
            );
            parse(&m)
        };
        let home = state(profile_space(ALICE).unwrap(), group_policy(None), &[]);
        let src = Source {
            states: vec![in_group.clone()],
            admitted: vec![CAROL],
            communities: vec![],
        };
        // A post in Alice's group: Bob, a member, sees the pin; Carol, who
        // sees the profile as everyone, doesn't; nor does anyone when the
        // reader doesn't hold the group.
        let hidden = pin(group
            .record(ALICE, POST, "3mbaaaaaaaaa2")
            .unwrap()
            .to_string());
        let p = hidden.pinned_post.clone().unwrap();
        assert!(can_view_profile(
            Some(CAROL),
            &uri(),
            &hidden,
            &home,
            &src,
            &OK
        ));
        let sees = |v: &str, s: PinnedState<'_>| can_view_pinned_post(Some(v), ALICE, &p, s, &OK);
        assert!(sees(BOB, PinnedState::Hidden(Some(&in_group))));
        assert!(sees(ALICE, PinnedState::Hidden(Some(&in_group))));
        assert!(!sees(CAROL, PinnedState::Hidden(Some(&in_group))));
        assert!(!sees(BOB, PinnedState::Hidden(None)));
        // Blocks cut, as for the post itself.
        let blocked = Ctx {
            blocked: vec![(ALICE, BOB)],
        };
        assert!(!can_view_pinned_post(
            Some(BOB),
            ALICE,
            &p,
            PinnedState::Hidden(Some(&in_group)),
            &blocked
        ));
        // A state that doesn't match the target shows nothing.
        assert!(!sees(BOB, PinnedState::Public));
        assert!(!sees(
            BOB,
            PinnedState::Private {
                viewer_passes: true
            }
        ));
        // A public post: whoever sees the profile.
        let public = pin(format!("at://{BOB}/app.bsky.feed.post/3mbaaaaaaaaa2"));
        let pp = public.pinned_post.unwrap();
        assert!(can_view_pinned_post(
            Some(CAROL),
            ALICE,
            &pp,
            PinnedState::Public,
            &OK
        ));
        assert!(!can_view_pinned_post(
            None,
            ALICE,
            &pp,
            PinnedState::Public,
            &OK
        ));
        // Alice's private post, by its at:space URI or its public alias:
        // the owner, and a viewer who passes her rules.
        for form in [
            crate::space::private_space(ALICE)
                .unwrap()
                .record(ALICE, BSKY_POST, "3mbaaaaaaaaa2")
                .unwrap()
                .to_string(),
            format!("at://{ALICE}/app.bsky.feed.post/3mbaaaaaaaaa2"),
        ] {
            let pv = pin(form.clone()).pinned_post.unwrap();
            let private = |v: &str, passes: bool| {
                can_view_pinned_post(
                    Some(v),
                    ALICE,
                    &pv,
                    PinnedState::Private {
                        viewer_passes: passes,
                    },
                    &OK,
                )
            };
            assert!(private(BOB, true), "{form}");
            assert!(!private(BOB, false), "{form}");
            assert!(private(ALICE, false), "{form}");
        }
        // Someone else's public post can't stand for Alice's private one.
        assert!(!can_view_pinned_post(
            Some(BOB),
            ALICE,
            &pp,
            PinnedState::Private {
                viewer_passes: true
            },
            &OK
        ));
    }

    #[test]
    fn a_profile_space_with_members_shows_to_nobody() {
        let p = parse(&record(vec![audience(AUDIENCE_EVERYONE, None)]));
        let leaky = state(profile_space(ALICE).unwrap(), group_policy(None), &[BOB]);
        let src = Source {
            states: vec![],
            admitted: vec![BOB],
            communities: vec![],
        };
        assert!(!can_view_profile(Some(BOB), &uri(), &p, &leaky, &src, &OK));
        assert!(!can_view_profile(
            Some(ALICE),
            &uri(),
            &p,
            &leaky,
            &src,
            &OK
        ));
    }

    #[test]
    fn a_profile_space_with_the_wrong_policy_shows_to_nobody() {
        use umbrae_core::policy::{MemberPolicy, Policy};
        let p = parse(&record(vec![audience(AUDIENCE_EVERYONE, None)]));
        let src = Source {
            states: vec![],
            admitted: vec![BOB],
            communities: vec![],
        };
        let member = |public_read, publish_members| {
            Policy::Member(MemberPolicy {
                public_read,
                public_write: false,
                allowed_apps: None,
                publish_policy: true,
                publish_members,
            })
        };
        let home = profile_space(ALICE).unwrap();
        // Unpublished members (a hidden member reads it), public read, and a
        // managed policy: each refused for the owner and for an admitted viewer.
        for space in [
            state(home.clone(), member(false, false), &[]),
            state(home.clone(), member(true, true), &[]),
            state(home.clone(), managed_policy(APP), &[]),
            SpaceState::new(home.clone(), None),
        ] {
            for v in [ALICE, BOB] {
                assert!(
                    !can_view_profile(Some(v), &uri(), &p, &space, &src, &OK),
                    "{v} {:?}",
                    space.policy
                );
            }
        }
    }

    #[test]
    fn audiences_validate() {
        let at = |m: &BTreeMap<String, Value>| validate_record(&uri(), m);
        // Required in the profile space.
        let mut missing = record(vec![]);
        missing.remove("audiences");
        assert!(at(&missing).is_err());
        // Someone else's group; a community audience naming a space, or a
        // malformed ref; a duplicate.
        let bobs = group_space(BOB, GROUP).unwrap();
        assert!(at(&record(vec![audience(AUDIENCE_GROUP, Some(&bobs))])).is_err());
        let fake = group_space(ALICE, GROUP).unwrap();
        assert!(at(&record(vec![audience(AUDIENCE_COMMUNITY, Some(&fake))])).is_err());
        assert!(at(&record(vec![community("Art")])).is_err());
        for dup in [audience(AUDIENCE_FOLLOWERS, None), community("art")] {
            assert!(at(&record(vec![dup.clone(), dup])).is_err());
        }
        assert!(at(&record(vec![community("art"), community("music")])).is_ok());
        // Unknown types are dropped: they grant nothing.
        let p = parse(&record(vec![audience(
            "tools.umbrae.profile#futureAudience",
            None,
        )]));
        assert_eq!(p.audiences, Some(vec![]));
        // Only the owner's profile goes in its profile space.
        let bob_here = profile_space(ALICE)
            .unwrap()
            .record(BOB, PROFILE, SELF_RKEY)
            .unwrap();
        assert!(validate_record(&bob_here, &record(vec![])).is_err());
        // A legacy copy may not list audiences.
        let legacy = followers_space(ALICE)
            .unwrap()
            .record(ALICE, PROFILE, SELF_RKEY)
            .unwrap();
        assert!(validate_record(&legacy, &record(vec![])).is_err());
        let mut plain = record(vec![]);
        plain.remove("audiences");
        assert!(matches!(
            validate_record(&legacy, &plain),
            Ok(Some(Record::Profile(p))) if p.audiences.is_none()
        ));
    }
}
