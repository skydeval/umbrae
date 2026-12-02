//! Private accounts: who sees a private account's records, which
//! interactions count, and what stays inside when the owner goes public.
//!
//! A private account keeps its posts, reposts, likes and their gates in its
//! private space ([`crate::space::private_space`]), with the rules that say
//! who may see them. The serving app is the space's only reader. It checks
//! the rules live, on every read, like a block, so a change applies to every
//! record at once:
//! - the owner sees everything;
//! - anyone else must pass **any** rule, have no block with the owner
//!   either way (blocks, and list blocks either one subscribes to), and be
//!   active;
//! - fail closed: an empty `allow` means the owner alone; an unknown rule
//!   type grants nothing; with no rules record, `#approvedFollowers` alone
//!   applies; an input the app can't answer right now grants nothing.
//!
//! Others' replies, likes, reposts and quotes of the owner's records sit in
//! the private space, in their own repos. They show only while their author
//! passes the rules too ([`interaction_counts`]). The PDS keeps listing an
//! author who lost access as a writer, and the app's credential still reads
//! their repo, so the app filters.
//!
//! The read surface answers each held record with [`private_read`]: the
//! record, the block notice for the two parties of a block (hidden ones
//! included) where it's the only thing hiding the record, or not found.
//!
//! The serving app's moderators see private content through its moderation
//! paths, whatever the rules say. They don't pass the rules: no
//! `checkAccess` write, and they're never shown as followers.
//!
//! Takedowns and labels here follow the rules for spaces in general
//! ([`crate::labeler`]): the owner's `!takedown` on a record in this space
//! hides it where the serving app's spaces configuration honors it for this
//! type (on by default; [`crate::labeler::apply_takedowns`]). An in-space
//! label counts only from an account the app lists in `label_writers` (the
//! writer set minus the owner), where the reader trusts it as a labeler.
//!
//! Approved followers are the owner's approvals in the private space
//! ([`approved_followers`]), which the app syncs with its own attestation,
//! so a change reaches it while the owner is offline. Only the owner and the
//! app read them, and the app never serves them, or the rules, to viewers.
//!
//! A follower leaves with `tools.umbrae.private.unfollow` at the app. The
//! unfollow stands until the account requests again ([`Unfollowed`]): until
//! then none of its approvals count, and after that only those the app first
//! saw after the request ([`approved_followers_since`]). The approvals left
//! behind are `listRequests`' departures ([`departed_approvals`]), which the
//! owner's client deletes by key.
//!
//! `getTimeline` gives a caller the posts and reposts of the private
//! accounts that feed it ([`feeds`]): itself, and those it may see and
//! follows, as an approved follower ([`private_following`]) or publicly.
//! Each item must also be shown by [`private_read`] in its own space. Items
//! sort by [`sort_at`], the earlier of `createdAt` and the app's first
//! sighting, then by URI, newest first.
//!
//! `tools.umbrae.notification.listNotifications` tells an account of the
//! posts, likes and reposts in the private spaces an app serves that act on
//! its records or mention it
//! ([`notify_targets`]), each only while [`private_read`] would show the
//! record to it ([`notification_shown`]), so a mention notifies only
//! accounts the space's owner admits. Follow requests go to the owner
//! ([`follow_request_shown`]), and approvals to the follower
//! ([`follow_approved_shown`]). Read or not is the app's own clock
//! ([`is_read`]), and `seenAt` only moves forward ([`advance_seen`]).
//!
//! Going public moves the owner's records back, except those that must
//! stay: the rules and approvals, every record by another account, and any owner's record that
//! names, even through another, a record that stays ([`stays_private`]).
//! What goes public has its own `at:space` references rewritten to the
//! public form ([`going_public_value`]).

use crate::access::{Tri, ViewContext};
use crate::placement::leaks_hidden;
use crate::space::public_uri;
use std::collections::{BTreeMap, BTreeSet};
use umbrae_core::drisl::Value;
use umbrae_core::uri::{contains_space_uri, is_valid_did, SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    validate_private_record, PrivatePost, PrivateRecord, PublicUri, Rule, Rules, Target, BSKY_LIST,
    BSKY_POST, PRIVATE_APPROVAL, PRIVATE_COLLECTIONS, PRIVATE_RULES, PRIVATE_SPACE_TYPE, SELF_RKEY,
};

type Map = BTreeMap<String, Value>;

/// What the serving app knows for the rules. Each answer is `Unknown` when
/// the app can't say right now, and then it grants nothing.
pub trait PrivateInputs {
    /// Whether `owner` approved `viewer`: at least one of the owner's
    /// approvals in its private space names them and counts after any
    /// unfollow ([`approved_followers_since`]),
    /// from the app's current sync of the space, made with its own
    /// attestation. `Unknown` without a current state.
    fn approved_follower(&self, owner: &str, viewer: &str) -> Tri;
    /// Whether `a` follows `b` publicly (`app.bsky.graph.follow`).
    fn follows(&self, a: &str, b: &str) -> Tri;
    /// Whether `did` is on the public list `list`.
    fn on_list(&self, list: &PublicUri, did: &str) -> Tri;
    /// Whether either account subscribes to a block list
    /// (`app.bsky.graph.listblock`) that has the other on it.
    fn list_blocked(&self, a: &str, b: &str) -> Tri;
}

/// Whether `viewer` may see `owner`'s private records. `rules` is the
/// owner's rules record, `None` when there's none. A record that fails
/// validation shows to the owner alone: pass `Some(&Rules::default())`.
pub fn can_view_private(
    viewer: Option<&str>,
    owner: &str,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    let Some(viewer) = viewer else {
        return false;
    };
    if viewer == owner {
        return true;
    }
    if ctx.is_active(viewer) != Tri::Yes
        || ctx.blocked(viewer, owner) != Tri::No
        || inputs.list_blocked(viewer, owner) != Tri::No
    {
        return false;
    }
    let default = [Rule::ApprovedFollowers];
    let allow = rules.map_or(&default[..], |r| &r.allow[..]);
    allow.iter().any(|rule| passes(rule, viewer, owner, inputs))
}

fn passes(rule: &Rule, viewer: &str, owner: &str, inputs: &impl PrivateInputs) -> bool {
    let yes = |t: Tri| t == Tri::Yes;
    match rule {
        Rule::ApprovedFollowers => yes(inputs.approved_follower(owner, viewer)),
        Rule::Following => yes(inputs.follows(owner, viewer)),
        Rule::Mutuals => yes(inputs.follows(owner, viewer)) && yes(inputs.follows(viewer, owner)),
        Rule::List(list) => {
            list.did == owner && list.collection == BSKY_LIST && yes(inputs.on_list(list, viewer))
        }
        _ => false,
    }
}

/// Whether `viewer` follows `owner` as `getAccess`' `following` says: it
/// may see the owner's records, isn't the owner, the rules hold
/// `#approvedFollowers` (or there's no rules record), and an approval of it
/// counts (`approved_follower`, after unfollows). Another rule admitting it
/// doesn't make it a follower.
pub fn private_following(
    viewer: Option<&str>,
    owner: &str,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    let has_rule = rules.is_none_or(|r| r.allow.contains(&Rule::ApprovedFollowers));
    viewer.is_some_and(|v| {
        v != owner
            && has_rule
            && can_view_private(viewer, owner, rules, inputs, ctx)
            && inputs.approved_follower(owner, v) == Tri::Yes
    })
}

/// Whether private account `owner` feeds `viewer`'s `getTimeline`: it's
/// the viewer itself, or the viewer may see it now and follows it, as an
/// approved follower ([`private_following`]) or with a public follow
/// (`follows(viewer, owner)`). Being admitted by another rule isn't enough.
/// `rules` are the owner's own.
pub fn feeds(
    viewer: Option<&str>,
    owner: &str,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    let Some(v) = viewer else {
        return false;
    };
    v == owner
        || (can_view_private(viewer, owner, rules, inputs, ctx)
            && (private_following(viewer, owner, rules, inputs, ctx)
                || inputs.follows(v, owner) == Tri::Yes))
}

/// A timeline item's `sortAt`, in Unix milliseconds: the earlier of its
/// `createdAt` and `first_seen_ms`, the app's wall clock when it first saw
/// the record (by URI). A moved or backdated record sits at its
/// `createdAt`; a future-dated one at its first sighting. A `createdAt`
/// that doesn't parse gives the first sighting.
pub fn sort_at(created_at: &str, first_seen_ms: i64) -> i64 {
    parse_datetime_ms(created_at).map_or(first_seen_ms, |c| c.min(first_seen_ms))
}

/// An atproto datetime as Unix milliseconds (UTC), offsets applied and
/// finer fractions dropped; `None` when it doesn't parse.
pub fn parse_datetime_ms(s: &str) -> Option<i64> {
    crate::labeler::parse_datetime_ns(s).and_then(|ns| i64::try_from(ns.div_euclid(1_000_000)).ok())
}

/// Unix milliseconds as an atproto datetime in UTC, to the millisecond:
/// `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn datetime_ms(ms: i64) -> String {
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

/// A mention in a post's rich text.
const MENTION_FEATURE: &str = "app.bsky.richtext.facet#mention";

/// Why `tools.umbrae.notification.listNotifications` notifies an account:
/// its `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum NotifyReason {
    Mention,
    Reply,
    Quote,
    Like,
    Repost,
    /// To the owner, for a pending request; the author is the requester.
    FollowRequest,
    /// To the follower, once its request was approved; the author is the
    /// owner.
    FollowApproved,
    /// A top-level post by someone else in a space the recipient's
    /// new-post level covers ([`crate::notify::new_post_shown`]).
    SubscribedPost,
    /// To each current moderator of a community, for a pending request; the
    /// author is the requester.
    JoinRequest,
    /// To the invited account, for a pending invitation; no author.
    Invite,
    /// To the account whose request the app accepted, while it's still a
    /// member; no author.
    JoinApproved,
}

impl NotifyReason {
    /// The `reason` string.
    pub fn as_str(self) -> &'static str {
        match self {
            NotifyReason::Mention => "mention",
            NotifyReason::Reply => "reply",
            NotifyReason::Quote => "quote",
            NotifyReason::Like => "like",
            NotifyReason::Repost => "repost",
            NotifyReason::FollowRequest => "follow-request",
            NotifyReason::FollowApproved => "follow-approved",
            NotifyReason::SubscribedPost => "subscribed-post",
            NotifyReason::JoinRequest => "join-request",
            NotifyReason::Invite => "invite",
            NotifyReason::JoinApproved => "join-approved",
        }
    }

    /// Where one record notifies one recipient for several reasons, the one
    /// shown: `reply` over `quote` over `mention` over `subscribed-post`.
    /// Higher wins; the other reasons never compete for one record.
    pub fn precedence(self) -> u8 {
        match self {
            NotifyReason::Reply => 4,
            NotifyReason::Quote => 3,
            NotifyReason::Mention => 2,
            NotifyReason::SubscribedPost => 1,
            _ => 0,
        }
    }
}

/// One account a record in a private space would notify, before the live
/// check ([`notification_shown`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotifyTarget {
    pub recipient: String,
    pub reason: NotifyReason,
    /// The recipient's record acted on, as the record names it; the app
    /// maps it with [`current_subject`]. `None` for a mention.
    pub reason_subject: Option<Target>,
}

/// The DIDs a post's rich text mentions (`app.bsky.richtext.facet#mention`
/// features), valid ones only, each once, in order. Read from the raw
/// value, since [`PrivateRecord::Post`] carries no facets.
pub fn mentions(value: &Map) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(Value::Array(facets)) = value.get("facets") else {
        return out;
    };
    let features = facets.iter().filter_map(|f| match f {
        Value::Map(f) => match f.get("features") {
            Some(Value::Array(a)) => Some(a),
            _ => None,
        },
        _ => None,
    });
    for feature in features.flatten() {
        let Value::Map(m) = feature else { continue };
        let is_mention = matches!(m.get("$type"), Some(Value::Text(t)) if t == MENTION_FEATURE);
        if let (true, Some(Value::Text(did))) = (is_mention, m.get("did")) {
            if is_valid_did(did) && !out.contains(did) {
                out.push(did.clone());
            }
        }
    }
    out
}

fn target_author(t: &Target) -> &str {
    match t {
        Target::Hidden(u) => u.author(),
        Target::Public(p) => &p.did,
    }
}

fn target_collection(t: &Target) -> &str {
    match t {
        Target::Hidden(u) => u.collection(),
        Target::Public(p) => &p.collection,
    }
}

/// Who a record in a private space notifies, and why, from the record
/// alone. Nothing unless it validates as a post, like or repost.
/// - a like or repost: the subject's author;
/// - a reply: the parent's author, and the root's author when that's
///   someone else;
/// - a quote of an `app.bsky.feed.post`: its author;
/// - mentions ([`mentions`]): each mentioned account.
///
/// One per recipient, `reply` over `quote` over `mention`, and never the
/// record's own author. Each must still pass [`notification_shown`], so a
/// mention notifies only accounts the space's owner admits.
pub fn notify_targets(uri: &SpaceRecordUri, value: &Map) -> Vec<NotifyTarget> {
    fn add(
        out: &mut Vec<NotifyTarget>,
        author: &str,
        reason: NotifyReason,
        subject: Option<&Target>,
        to: &str,
    ) {
        if to != author && !out.iter().any(|t| t.recipient == to) {
            out.push(NotifyTarget {
                recipient: to.to_owned(),
                reason,
                reason_subject: subject.cloned(),
            });
        }
    }
    let author = uri.author();
    let mut out = Vec::new();
    match validate_private_record(uri, value) {
        Ok(Some(PrivateRecord::Like(s))) => {
            add(
                &mut out,
                author,
                NotifyReason::Like,
                Some(&s.target),
                target_author(&s.target),
            );
        }
        Ok(Some(PrivateRecord::Repost(s))) => {
            add(
                &mut out,
                author,
                NotifyReason::Repost,
                Some(&s.target),
                target_author(&s.target),
            );
        }
        Ok(Some(PrivateRecord::Post(p))) => {
            if let Some(r) = &p.reply {
                for t in [&r.parent.target, &r.root.target] {
                    add(
                        &mut out,
                        author,
                        NotifyReason::Reply,
                        Some(t),
                        target_author(t),
                    );
                }
            }
            if let Some(q) = p
                .quote
                .as_ref()
                .filter(|q| target_collection(&q.target) == BSKY_POST)
            {
                add(
                    &mut out,
                    author,
                    NotifyReason::Quote,
                    Some(&q.target),
                    target_author(&q.target),
                );
            }
            for did in mentions(value) {
                add(&mut out, author, NotifyReason::Mention, None, &did);
            }
        }
        _ => {}
    }
    out
}

/// Where a subject named in private space `space` lives now, both ways:
/// the owner's public alias of a record held in the space is its `at:space`
/// form; the owner's `at:space` record that isn't held (moved back out on
/// going public, or deleted) is its public form; another account's
/// `at:space` record that isn't held is `None`. Anything else is as named.
pub fn current_subject(
    space: &SpaceRef,
    target: &Target,
    is_held: impl Fn(&SpaceRecordUri) -> bool,
) -> Option<Target> {
    match target {
        Target::Public(p) if p.did == space.authority() => {
            match space.record(&p.did, &p.collection, &p.rkey) {
                Ok(u) if is_held(&u) => Some(Target::Hidden(u)),
                _ => Some(target.clone()),
            }
        }
        Target::Public(_) => Some(target.clone()),
        Target::Hidden(u) if is_held(u) => Some(target.clone()),
        Target::Hidden(u) if u.space() == space => public_uri(u).map(Target::Public),
        Target::Hidden(_) => None,
    }
}

/// Whether the held post `post` is a direct reply of `node` in private space
/// `space`, for `tools.umbrae.private.getPostThread`'s replies: its stored
/// `reply.parent`, mapped by [`current_subject`], is `node` mapped the same
/// way. `node` may be a held post, in either form, or a public record: a
/// public reply the owner answered holds the owner's answers as its own
/// replies.
pub fn is_reply_to(
    space: &SpaceRef,
    node: &Target,
    post: &PrivatePost,
    is_held: impl Fn(&SpaceRecordUri) -> bool,
) -> bool {
    let Some(r) = &post.reply else {
        return false;
    };
    let parent = current_subject(space, &r.parent.target, &is_held);
    parent.is_some() && parent == current_subject(space, node, &is_held)
}

/// Whether a record-based notification of `uri` shows to `recipient` now:
/// it isn't the author's own, the author is active (the owner included),
/// and [`private_read`] shows the record to the recipient under its
/// space's `rules`, so the recipient passes them and no block runs either
/// way with the author. A recipient outside the rules gets nothing, a
/// mention included; a block notice is never a notification. The app adds
/// its takedown check and the subject's ([`current_subject`]).
pub fn notification_shown(
    recipient: &str,
    uri: &SpaceRecordUri,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    recipient != uri.author()
        && ctx.is_active(uri.author()) == Tri::Yes
        && private_read(Some(recipient), uri, rules, inputs, ctx) == PrivateRead::Shown
}

/// Whether the owner's `follow-request` notification for `requester`'s
/// pending request shows: the requester is active, and no block or list
/// block, the owner's hidden ones folded into `ctx`, runs either way.
/// Whether the request is still pending is the app's own state.
pub fn follow_request_shown(
    owner: &str,
    requester: &str,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    requester != owner
        && ctx.is_active(requester) == Tri::Yes
        && ctx.blocked(owner, requester) == Tri::No
        && inputs.list_blocked(owner, requester) == Tri::No
}

/// Whether `follower`'s `follow-approved` notification from `owner` shows:
/// the owner is active and the follower is `following` now
/// ([`private_following`]).
pub fn follow_approved_shown(
    follower: &str,
    owner: &str,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    ctx.is_active(owner) == Tri::Yes && private_following(Some(follower), owner, rules, inputs, ctx)
}

/// How long before `seenAt` a record's `createdAt` may be and still come in
/// unread, when the app first sees it after `seenAt`: one hour, longer than
/// the app's resync.
pub const NOTIFY_READ_GRACE_MS: i64 = 3_600_000;

/// Whether a notification is read, by the app's own clock rather than
/// `indexedAt`. Unread when no `seenAt` is stored, or when the app first
/// saw it after `seenAt` and its `createdAt` is no more than
/// [`NOTIFY_READ_GRACE_MS`] before `seenAt`. So a record synced late stays
/// unread, and a moved history, with old `createdAt`s, comes in read. An
/// unparseable `createdAt` (`None`) counts as the first sighting. A follow
/// reason passes its time as both: `is_read(Some(t), t, seen)`.
pub fn is_read(created_ms: Option<i64>, first_seen_ms: i64, seen_at_ms: Option<i64>) -> bool {
    let Some(seen) = seen_at_ms else {
        return false;
    };
    let created = created_ms.unwrap_or(first_seen_ms);
    !(first_seen_ms > seen && created > seen.saturating_sub(NOTIFY_READ_GRACE_MS))
}

/// The caller's `seenAt` after `updateSeen`: the value asked, no later
/// than the app's clock, and never earlier than the one stored.
pub fn advance_seen(stored_ms: Option<i64>, asked_ms: i64, now_ms: i64) -> i64 {
    let asked = asked_ms.min(now_ms);
    stored_ms.map_or(asked, |s| s.max(asked))
}

/// Whether a record in a private space, which passed
/// `validate_private_record`, shows now: the owner's always, another
/// account's only while its author passes the owner's rules. Viewers must
/// pass the rules too ([`can_view_private`]).
pub fn interaction_counts(
    uri: &SpaceRecordUri,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> bool {
    let space = uri.space();
    if space.space_type() != PRIVATE_SPACE_TYPE || space.skey() != SELF_RKEY {
        return false;
    }
    let owner = space.authority();
    uri.author() == owner || can_view_private(Some(uri.author()), owner, rules, inputs, ctx)
}

/// What the private read surface (`getRecords`, and `listInteractions`'
/// items) answers a viewer for a record the app holds in a private space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateRead {
    /// The record, its value served with the references the viewer can't
    /// follow removed ([`crate::app::redact_private_value`]).
    Shown,
    /// `tools.umbrae.community.defs#blockedPost`: a block between the
    /// viewer and the record's author, either way, public or hidden, is the
    /// only thing hiding it.
    Blocked,
    /// `notFound`, the same as for a record that isn't there.
    NotFound,
}

/// Decide what `viewer` gets for the held record at `uri`, in a private
/// space whose owner's rules are `rules`. It shows when the viewer passes
/// the rules ([`can_view_private`]), the record counts
/// ([`interaction_counts`]), and no block, or list block, runs either way
/// between the viewer and its author. Only the five native collections are
/// ever served; the rules and approvals answer `NotFound`.
///
/// A block notice only when the block is the only reason: the record shows
/// once the blocks between the viewer and its author alone are lifted.
/// Anything else hiding it (the viewer outside the rules, the author no
/// longer passing them, another block) gives `NotFound`, so a notice never
/// reveals more than the block itself. A third party never gets `Blocked`
/// for someone else's block.
pub fn private_read(
    viewer: Option<&str>,
    uri: &SpaceRecordUri,
    rules: Option<&Rules>,
    inputs: &impl PrivateInputs,
    ctx: &impl ViewContext,
) -> PrivateRead {
    let space = uri.space();
    let native = PRIVATE_COLLECTIONS
        .iter()
        .any(|c| *c == uri.collection() && *c != PRIVATE_RULES);
    if !native || space.space_type() != PRIVATE_SPACE_TYPE || space.skey() != SELF_RKEY {
        return PrivateRead::NotFound;
    }
    let (owner, author) = (space.authority(), uri.author());
    let shown = |i: &dyn Fn(&str, &str) -> Tri, c: &dyn Fn(&str, &str) -> Tri| {
        let unblocked =
            |v: &str| v == author || (c(v, author) == Tri::No && i(v, author) == Tri::No);
        let (i, c) = (Lifted(inputs, i), Lifted(ctx, c));
        viewer.is_some_and(unblocked)
            && can_view_private(viewer, owner, rules, &i, &c)
            && interaction_counts(uri, rules, &i, &c)
    };
    let as_is_i = |a: &str, b: &str| inputs.list_blocked(a, b);
    let as_is_c = |a: &str, b: &str| ctx.blocked(a, b);
    if shown(&as_is_i, &as_is_c) {
        return PrivateRead::Shown;
    }
    let Some(v) = viewer else {
        return PrivateRead::NotFound;
    };
    let pair = |a: &str, b: &str| (a == v && b == author) || (a == author && b == v);
    let blocked = v != author
        && (ctx.blocked(v, author) == Tri::Yes || inputs.list_blocked(v, author) == Tri::Yes);
    let lift_i = |a: &str, b: &str| {
        if pair(a, b) {
            Tri::No
        } else {
            inputs.list_blocked(a, b)
        }
    };
    let lift_c = |a: &str, b: &str| {
        if pair(a, b) {
            Tri::No
        } else {
            ctx.blocked(a, b)
        }
    };
    if blocked && shown(&lift_i, &lift_c) {
        PrivateRead::Blocked
    } else {
        PrivateRead::NotFound
    }
}

/// Inputs or a context with their block answers replaced.
struct Lifted<'a, T: ?Sized, F: ?Sized>(&'a T, &'a F);

impl<T: PrivateInputs, F: Fn(&str, &str) -> Tri + ?Sized> PrivateInputs for Lifted<'_, T, F> {
    fn approved_follower(&self, owner: &str, viewer: &str) -> Tri {
        self.0.approved_follower(owner, viewer)
    }
    fn follows(&self, a: &str, b: &str) -> Tri {
        self.0.follows(a, b)
    }
    fn on_list(&self, list: &PublicUri, did: &str) -> Tri {
        self.0.on_list(list, did)
    }
    fn list_blocked(&self, a: &str, b: &str) -> Tri {
        (self.1)(a, b)
    }
}

impl<T: ViewContext, F: Fn(&str, &str) -> Tri + ?Sized> ViewContext for Lifted<'_, T, F> {
    fn is_active(&self, did: &str) -> Tri {
        self.0.is_active(did)
    }
    fn blocked(&self, a: &str, b: &str) -> Tri {
        (self.1)(a, b)
    }
}

/// The owner's approved followers: the subjects of the owner's valid
/// `tools.umbrae.private.approval` records in private space `space`.
/// Another author's approvals, which a tracked writer can put there, count
/// for nothing; so do invalid ones and records of any other space. Several
/// approvals of one account are harmless: it stays approved until the last
/// is deleted.
pub fn approved_followers<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map)>,
) -> BTreeSet<String> {
    records
        .into_iter()
        .filter(|(uri, _)| uri.space() == space && uri.collection() == PRIVATE_APPROVAL)
        .filter_map(|(uri, value)| match validate_private_record(uri, value) {
            Ok(Some(PrivateRecord::Approval(a))) => Some(a.subject),
            _ => None,
        })
        .collect()
}

/// Where an account stands with an owner after unfollowing it
/// (`tools.umbrae.private.unfollow`), as the serving app recorded it. An
/// account with no unfollow on record has no entry, and every approval of
/// it counts, as in [`approved_followers`].
///
/// Times are the app's own order of events, a counter or a monotonic clock
/// it persists with these entries; never a record's `createdAt` or key,
/// which the owner's client sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unfollowed {
    /// None of the account's approvals count: after an unfollow, or after
    /// it withdrew a request that was still pending.
    Standing,
    /// The account requested again at this point in the app's order. Only
    /// approvals the app first saw after it count.
    Requested(u64),
}

impl Unfollowed {
    /// Whether an approval of the account that the app first saw at `seen`
    /// counts. `None`, no sighting held, counts as seen before every
    /// request, so it doesn't: fail closed.
    pub fn counts(self, seen: Option<u64>) -> bool {
        match self {
            Unfollowed::Standing => false,
            Unfollowed::Requested(at) => seen.is_some_and(|s| s > at),
        }
    }
}

/// The owner's valid approvals in `space`, each with its subject and
/// whether it counts under `unfollows`.
fn approvals_since<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map, Option<u64>)>,
    unfollows: &BTreeMap<(String, String), Unfollowed>,
) -> Vec<(&'a SpaceRecordUri, String, bool)> {
    let owner = space.authority();
    records
        .into_iter()
        .filter(|(uri, _, _)| uri.space() == space && uri.collection() == PRIVATE_APPROVAL)
        .filter_map(
            |(uri, value, seen)| match validate_private_record(uri, value) {
                Ok(Some(PrivateRecord::Approval(a))) => {
                    let counts = unfollows
                        .get(&(owner.to_owned(), a.subject.clone()))
                        .is_none_or(|u| u.counts(seen));
                    Some((uri, a.subject, counts))
                }
                _ => None,
            },
        )
        .collect()
}

/// The owner's approved followers once unfollows are applied: as
/// [`approved_followers`], but an account with an unfollow on record counts
/// only through approvals [`Unfollowed::counts`] admits. `records` carry
/// the app's first sighting of each record in its order of events (`None`
/// when it holds none). `unfollows` is keyed by (owner, account); entries
/// of other owners don't apply here.
///
/// So an unfollow stands until the account asks again: the owner can't
/// approve it back in unasked, and an approval in flight across the unfollow
/// grants nothing.
pub fn approved_followers_since<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map, Option<u64>)>,
    unfollows: &BTreeMap<(String, String), Unfollowed>,
) -> BTreeSet<String> {
    approvals_since(space, records, unfollows)
        .into_iter()
        .filter(|(_, _, counts)| *counts)
        .map(|(_, subject, _)| subject)
        .collect()
}

/// `listRequests`' departures: per account, the record keys of the owner's
/// valid approvals that don't count because of an unfollow, sorted. The
/// owner's client deletes exactly these keys, never an account's other
/// approvals. A key listed here never counts again (standing counts
/// nothing, and a stale key was seen before any later request), so
/// deleting it is always safe.
pub fn departed_approvals<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map, Option<u64>)>,
    unfollows: &BTreeMap<(String, String), Unfollowed>,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (uri, subject, counts) in approvals_since(space, records, unfollows) {
        if !counts {
            out.entry(subject).or_default().push(uri.rkey().to_owned());
        }
    }
    for keys in out.values_mut() {
        keys.sort();
        keys.dedup();
    }
    out
}

/// The records of private space `space` that stay in it when the owner goes
/// public: the rules (and anything else outside the native collections,
/// such as the PDS's policy record), every record by another account, and
/// every owner's record that names a record that stays, applied until
/// nothing more changes. A
/// reference names a record in the space by its `at:space` URI or, for the
/// owner's, its public alias. An owner's record naming any other space URI
/// stays too. The client computes this before moving anything; the owner's
/// records not in the set go public.
pub fn stays_private<'a>(
    space: &SpaceRef,
    records: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a Map)>,
) -> BTreeSet<SpaceRecordUri> {
    let owner = space.authority();
    let mut stay = BTreeSet::new();
    let mut own = Vec::new();
    for (uri, value) in records {
        if uri.space() != space {
            continue;
        }
        let native =
            PRIVATE_COLLECTIONS.contains(&uri.collection()) && uri.collection() != PRIVATE_RULES;
        if uri.author() != owner || !native {
            stay.insert(uri.clone());
            continue;
        }
        let mut refs = Vec::new();
        let mut foreign = false;
        references(&Value::Map(value.clone()), space, &mut refs, &mut foreign);
        if foreign {
            stay.insert(uri.clone());
        } else {
            own.push((uri, refs));
        }
    }
    loop {
        let before = stay.len();
        for (uri, refs) in &own {
            if !stay.contains(*uri) && refs.iter().any(|r| r.author() != owner || stay.contains(r))
            {
                stay.insert((*uri).clone());
            }
        }
        if stay.len() == before {
            return stay;
        }
    }
}

/// Collect the records in `space` that `v` names, mapping the owner's
/// public aliases to the space form. `foreign` is set for a space URI that
/// isn't a record of `space`.
fn references(v: &Value, space: &SpaceRef, out: &mut Vec<SpaceRecordUri>, foreign: &mut bool) {
    match v {
        Value::Text(t) => match Target::parse(t) {
            Ok(Target::Hidden(u)) if u.space() == space => out.push(u),
            Ok(Target::Public(p)) if p.did == space.authority() => {
                if let Ok(u) = space.record(&p.did, &p.collection, &p.rkey) {
                    out.push(u);
                }
            }
            _ if contains_space_uri(t) => *foreign = true,
            _ => {}
        },
        Value::Array(a) => a.iter().for_each(|x| references(x, space, out, foreign)),
        Value::Map(m) => m.values().for_each(|x| references(x, space, out, foreign)),
        _ => {}
    }
}

/// The value an owner's record takes when it goes public from private
/// space `space`: each `at:space` URI of the owner's own records there is
/// rewritten to its public form. CIDs stay, since readers match the owner's
/// records by URI. `None` if the result would still name a hidden record:
/// that record stays ([`stays_private`]).
pub fn going_public_value(space: &SpaceRef, value: &Map) -> Option<Map> {
    let out: Map = value
        .iter()
        .map(|(k, v)| (k.clone(), rewrite(v, space)))
        .collect();
    (!leaks_hidden(&Value::Map(out.clone()))).then_some(out)
}

fn rewrite(v: &Value, space: &SpaceRef) -> Value {
    match v {
        Value::Text(t) => match Target::parse(t) {
            Ok(Target::Hidden(u)) if u.space() == space && u.author() == space.authority() => {
                Value::Text(format!(
                    "at://{}/{}/{}",
                    u.author(),
                    u.collection(),
                    u.rkey()
                ))
            }
            _ => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(|x| rewrite(x, space)).collect()),
        Value::Map(m) => Value::Map(
            m.iter()
                .map(|(k, x)| (k.clone(), rewrite(x, space)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{private_space, public_uri};
    use umbrae_core::cid::Cid;
    use umbrae_core::scope::SpacePermission;
    use umbrae_lexicons::{BSKY_LIKE, BSKY_POST};

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const DAN: &str = "did:plc:danddddddddddddddddddddd";
    const NOW: &str = "2025-01-27T12:00:00.000Z";

    /// Answers from fixed tables; anything listed in `unknown` is
    /// `Unknown`.
    #[derive(Default)]
    struct Inputs {
        followers: Vec<&'static str>,
        follows: Vec<(&'static str, &'static str)>,
        lists: Vec<(String, &'static str)>,
        list_blocks: Vec<(&'static str, &'static str)>,
        /// Accounts whose follower, follow and list answers are unknown.
        unknown: Vec<&'static str>,
        /// Accounts whose list blocks are unknown.
        unknown_blocks: Vec<&'static str>,
    }
    impl Inputs {
        fn tri(&self, who: &str, hit: bool) -> Tri {
            if self.unknown.contains(&who) {
                Tri::Unknown
            } else if hit {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }
    impl PrivateInputs for Inputs {
        fn approved_follower(&self, owner: &str, viewer: &str) -> Tri {
            self.tri(viewer, owner == ALICE && self.followers.contains(&viewer))
        }
        fn follows(&self, a: &str, b: &str) -> Tri {
            let hit = self.follows.iter().any(|&(x, y)| (x, y) == (a, b));
            self.tri(if a == ALICE { b } else { a }, hit)
        }
        fn on_list(&self, list: &PublicUri, did: &str) -> Tri {
            let hit = self
                .lists
                .iter()
                .any(|(l, d)| *l == list.to_string() && *d == did);
            self.tri(did, hit)
        }
        fn list_blocked(&self, a: &str, b: &str) -> Tri {
            let hit = self
                .list_blocks
                .iter()
                .any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a));
            if self.unknown_blocks.contains(&a) {
                Tri::Unknown
            } else if hit {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }

    struct Ctx {
        blocked: Vec<(&'static str, &'static str)>,
        inactive: Vec<&'static str>,
    }
    impl ViewContext for Ctx {
        fn is_active(&self, did: &str) -> Tri {
            if self.inactive.contains(&did) {
                Tri::No
            } else {
                Tri::Yes
            }
        }
        fn blocked(&self, a: &str, b: &str) -> Tri {
            let hit = self
                .blocked
                .iter()
                .any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a));
            if hit {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }
    const OK: Ctx = Ctx {
        blocked: Vec::new(),
        inactive: Vec::new(),
    };

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn map(pairs: &[(&str, Value)]) -> Map {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect()
    }

    fn rules(allow: Vec<Rule>) -> Rules {
        let mut r = Rules::default();
        r.allow = allow;
        r
    }

    fn alices_list() -> PublicUri {
        PublicUri::parse(&format!("at://{ALICE}/app.bsky.graph.list/3mbpaaaaaaa2k")).unwrap()
    }

    fn sees(viewer: &str, r: Option<&Rules>, inputs: &Inputs, ctx: &Ctx) -> bool {
        can_view_private(Some(viewer), ALICE, r, inputs, ctx)
    }

    #[test]
    fn each_rule_admits_its_own() {
        let inputs = Inputs {
            followers: vec![BOB],
            follows: vec![(ALICE, CAROL), (ALICE, DAN), (DAN, ALICE)],
            lists: vec![(alices_list().to_string(), BOB)],
            ..Inputs::default()
        };
        let only = |rule: Rule| rules(vec![rule]);
        let followers = only(Rule::ApprovedFollowers);
        assert!(sees(BOB, Some(&followers), &inputs, &OK));
        assert!(!sees(CAROL, Some(&followers), &inputs, &OK));
        // Following: Carol and Dan, whom Alice follows.
        let following = only(Rule::Following);
        assert!(sees(CAROL, Some(&following), &inputs, &OK));
        assert!(sees(DAN, Some(&following), &inputs, &OK));
        assert!(!sees(BOB, Some(&following), &inputs, &OK));
        // Mutuals: only Dan follows back.
        let mutuals = only(Rule::Mutuals);
        assert!(sees(DAN, Some(&mutuals), &inputs, &OK));
        assert!(!sees(CAROL, Some(&mutuals), &inputs, &OK));
        // A list of Alice's.
        let list = only(Rule::List(alices_list()));
        assert!(sees(BOB, Some(&list), &inputs, &OK));
        assert!(!sees(CAROL, Some(&list), &inputs, &OK));
        // Any rule admits.
        let either = rules(vec![Rule::ApprovedFollowers, Rule::Mutuals]);
        assert!(sees(BOB, Some(&either), &inputs, &OK));
        assert!(sees(DAN, Some(&either), &inputs, &OK));
        assert!(!sees(CAROL, Some(&either), &inputs, &OK));
        // Nobody signed out; the owner always.
        assert!(!can_view_private(None, ALICE, Some(&either), &inputs, &OK));
        assert!(sees(ALICE, Some(&rules(vec![])), &inputs, &OK));
    }

    #[test]
    fn a_list_that_isnt_the_owners_grants_nothing() {
        let bobs =
            PublicUri::parse(&format!("at://{BOB}/app.bsky.graph.list/3mbpaaaaaaa2k")).unwrap();
        let not_a_list =
            PublicUri::parse(&format!("at://{ALICE}/app.bsky.graph.follow/3mbpaaaaaaa2k")).unwrap();
        for list in [bobs, not_a_list] {
            let inputs = Inputs {
                lists: vec![(list.to_string(), CAROL)],
                ..Inputs::default()
            };
            assert!(
                !sees(
                    CAROL,
                    Some(&rules(vec![Rule::List(list.clone())])),
                    &inputs,
                    &OK
                ),
                "{list}"
            );
        }
    }

    #[test]
    fn blocks_list_blocks_and_inactive_accounts() {
        let inputs = Inputs {
            followers: vec![BOB, CAROL, DAN],
            list_blocks: vec![(CAROL, ALICE)],
            ..Inputs::default()
        };
        let r = rules(vec![Rule::ApprovedFollowers]);
        let ctx = Ctx {
            blocked: vec![(ALICE, BOB)],
            inactive: vec![DAN],
        };
        assert!(!sees(BOB, Some(&r), &inputs, &ctx), "a block");
        assert!(!sees(CAROL, Some(&r), &inputs, &ctx), "a list block");
        assert!(!sees(DAN, Some(&r), &inputs, &ctx), "inactive");
        assert!(sees(BOB, Some(&r), &inputs, &OK));
        // The other way round: Alice subscribes to a list blocking Bob.
        let theirs = Inputs {
            followers: vec![BOB],
            list_blocks: vec![(ALICE, BOB)],
            ..Inputs::default()
        };
        assert!(!sees(BOB, Some(&r), &theirs, &OK));
    }

    #[test]
    fn rules_fail_closed() {
        let inputs = Inputs {
            followers: vec![BOB],
            follows: vec![(ALICE, CAROL)],
            ..Inputs::default()
        };
        // Empty: the owner alone.
        let empty = rules(vec![]);
        assert!(!sees(BOB, Some(&empty), &inputs, &OK));
        assert!(sees(ALICE, Some(&empty), &inputs, &OK));
        // A record that failed validation, passed as the default.
        assert!(!sees(BOB, Some(&Rules::default()), &inputs, &OK));
        // No record: approved followers alone.
        assert!(sees(BOB, None, &inputs, &OK));
        assert!(!sees(CAROL, None, &inputs, &OK));
        // An unknown rule type is dropped when read, so it grants nothing.
        let r = map(&[
            ("$type", t("tools.umbrae.private.rules")),
            (
                "allow",
                Value::Array(vec![Value::Map(map(&[(
                    "$type",
                    t("tools.umbrae.private.rules#futureRule"),
                )]))]),
            ),
            ("createdAt", t(NOW)),
        ]);
        let uri = private_space(ALICE)
            .unwrap()
            .record(ALICE, "tools.umbrae.private.rules", "self")
            .unwrap();
        let Ok(Some(PrivateRecord::Rules(unknown))) = validate_private_record(&uri, &r) else {
            panic!("rules should validate");
        };
        assert!(unknown.allow.is_empty());
        assert!(!sees(BOB, Some(&unknown), &inputs, &OK));
        // An input the app can't answer grants nothing: Bob's follower
        // state, and Carol's follow, unknown.
        let unsure = Inputs {
            unknown: vec![BOB, CAROL],
            ..inputs
        };
        assert!(!sees(BOB, None, &unsure, &OK));
        assert!(!sees(
            CAROL,
            Some(&rules(vec![Rule::Following])),
            &unsure,
            &OK
        ));
        // An unknown list block denies, even for an approved follower.
        let mut blocks_unknown = Inputs {
            followers: vec![DAN],
            ..Inputs::default()
        };
        assert!(sees(DAN, None, &blocks_unknown, &OK));
        blocks_unknown.unknown_blocks.push(DAN);
        assert!(!sees(DAN, None, &blocks_unknown, &OK));
    }

    #[test]
    fn interactions_count_while_their_author_passes() {
        let space = private_space(ALICE).unwrap();
        let bobs = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        let alices = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa22").unwrap();
        let mut inputs = Inputs {
            followers: vec![BOB],
            ..Inputs::default()
        };
        assert!(interaction_counts(&bobs, None, &inputs, &OK));
        assert!(interaction_counts(&alices, None, &inputs, &OK));
        // Bob loses access: his reply hides, Alice's stays.
        inputs.followers.clear();
        assert!(!interaction_counts(&bobs, None, &inputs, &OK));
        assert!(interaction_counts(&alices, None, &inputs, &OK));
        // Not a private space.
        let group = crate::space::group_space(ALICE, "3mbbbbbbbbbb2")
            .unwrap()
            .record(ALICE, BSKY_POST, "3mbpaaaaaaa22")
            .unwrap();
        assert!(!interaction_counts(&group, None, &inputs, &OK));
    }

    #[test]
    fn the_read_surface_tells_the_two_parties_of_a_block() {
        use PrivateRead::{Blocked, NotFound, Shown};
        let space = private_space(ALICE).unwrap();
        let alices = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa22").unwrap();
        let bobs = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        let carols = space.record(CAROL, BSKY_POST, "3mbpaaaaaaa2f").unwrap();
        let inputs = Inputs {
            followers: vec![BOB, CAROL, DAN],
            ..Inputs::default()
        };
        let read = |v: &str, uri: &SpaceRecordUri, i: &Inputs, c: &Ctx| {
            private_read(Some(v), uri, None, i, c)
        };
        assert_eq!(read(BOB, &alices, &inputs, &OK), Shown);
        // Alice blocks Bob, hidden or public alike once folded in: Bob gets
        // the notice for her post, and Alice for his reply.
        let ab = Ctx {
            blocked: vec![(ALICE, BOB)],
            inactive: vec![],
        };
        assert_eq!(read(BOB, &alices, &inputs, &ab), Blocked);
        assert_eq!(read(ALICE, &bobs, &inputs, &ab), Blocked);
        // A third party sees nothing new: Alice's post shown, and Bob's
        // reply gone as for any author who no longer passes, not a notice.
        assert_eq!(read(DAN, &alices, &inputs, &ab), Shown);
        assert_eq!(read(DAN, &bobs, &inputs, &ab), NotFound);
        // A list block either way counts as a block.
        let lb = Inputs {
            list_blocks: vec![(BOB, ALICE)],
            ..inputs
        };
        assert_eq!(read(BOB, &alices, &lb, &OK), Blocked);
        let inputs = Inputs {
            list_blocks: vec![],
            ..lb
        };
        // Only the reason: Bob blocked and outside the rules gets notFound,
        // so the notice can't confirm a record he couldn't see anyway.
        let outside = Inputs {
            followers: vec![CAROL, DAN],
            ..Inputs::default()
        };
        assert_eq!(read(BOB, &alices, &outside, &ab), NotFound);
        // Dan blocks Carol, while Alice blocks Dan: Carol's reply hides from
        // Dan for the block with Alice too, so no notice names Carol.
        let both = Ctx {
            blocked: vec![(DAN, CAROL), (ALICE, DAN)],
            inactive: vec![],
        };
        assert_eq!(read(DAN, &carols, &inputs, &both), NotFound);
        let one = Ctx {
            blocked: vec![(DAN, CAROL)],
            inactive: vec![],
        };
        assert_eq!(read(DAN, &carols, &inputs, &one), Blocked);
        // Carol blocked by Alice is out for everyone: a third party's own
        // block with Carol doesn't lift that and show a notice.
        let owner_blocks = Ctx {
            blocked: vec![(DAN, CAROL), (ALICE, CAROL)],
            inactive: vec![],
        };
        assert_eq!(read(DAN, &carols, &inputs, &owner_blocks), NotFound);
        // Signed out, a rules record, and an approval: notFound.
        assert_eq!(private_read(None, &alices, None, &inputs, &ab), NotFound);
        let rules_uri = space.record(ALICE, PRIVATE_RULES, "self").unwrap();
        assert_eq!(read(BOB, &rules_uri, &inputs, &ab), NotFound);
        assert_eq!(read(ALICE, &rules_uri, &inputs, &OK), NotFound);
        let approval = space
            .record(ALICE, PRIVATE_APPROVAL, "3mbpaaaaaaa2g")
            .unwrap();
        assert_eq!(read(BOB, &approval, &inputs, &ab), NotFound);
    }

    fn sref(uri: &str) -> Value {
        Value::Map(map(&[
            ("uri", t(uri)),
            ("cid", t(&Cid::for_drisl(b"x").to_string())),
        ]))
    }

    fn reply_to(parent: &str, root: &str) -> Map {
        map(&[
            ("$type", t(BSKY_POST)),
            ("text", t("hi")),
            (
                "reply",
                Value::Map(map(&[("root", sref(root)), ("parent", sref(parent))])),
            ),
            ("createdAt", t(NOW)),
        ])
    }

    #[test]
    fn what_stays_is_a_fixpoint() {
        let space = private_space(ALICE).unwrap();
        let at = |author: &str, coll: &str, rkey: &str| space.record(author, coll, rkey).unwrap();
        let p1 = at(ALICE, BSKY_POST, "3mbpaaaaaaa22");
        let p1_alias = format!("at://{ALICE}/{BSKY_POST}/3mbpaaaaaaa22");
        // Bob's reply in Alice's thread; Alice's reply to it (names Bob's
        // in-boundary record); Alice's reply to that, by alias (a chain
        // through an owner's record that stays); Alice's like of it.
        let bobs = at(BOB, BSKY_POST, "3mbpaaaaaaa2e");
        let a1 = at(ALICE, BSKY_POST, "3mbpaaaaaaa2f");
        let a2 = at(ALICE, BSKY_POST, "3mbpaaaaaaa2g");
        let like = at(ALICE, BSKY_LIKE, "3mbpaaaaaaa2h");
        // Alice's own reply to p1, and a like of a public post: they go.
        let own_reply = at(ALICE, BSKY_POST, "3mbpaaaaaaa2i");
        let public_like = at(ALICE, BSKY_LIKE, "3mbpaaaaaaa2j");
        let carol_public = format!("at://{CAROL}/{BSKY_POST}/3mbpaaaaaaa25");
        let a2_alias = format!("at://{ALICE}/{BSKY_POST}/3mbpaaaaaaa2g");
        let p1_value = map(&[
            ("$type", t(BSKY_POST)),
            ("text", t("hi")),
            ("createdAt", t(NOW)),
        ]);
        let rules = at(ALICE, PRIVATE_RULES, SELF_RKEY);
        let rules_value = map(&[
            ("$type", t(PRIVATE_RULES)),
            ("allow", Value::Array(vec![])),
            ("createdAt", t(NOW)),
        ]);
        let policy = at(ALICE, "com.atproto.space.policy", SELF_RKEY);
        let records = [
            (policy.clone(), map(&[])),
            (rules.clone(), rules_value),
            (p1.clone(), p1_value),
            (bobs.clone(), reply_to(&p1.to_string(), &p1_alias)),
            (a1.clone(), reply_to(&bobs.to_string(), &p1.to_string())),
            (
                a2.clone(),
                reply_to(
                    &format!("at://{ALICE}/{BSKY_POST}/3mbpaaaaaaa2f"),
                    &p1_alias,
                ),
            ),
            (
                like.clone(),
                map(&[
                    ("$type", t(BSKY_LIKE)),
                    ("subject", sref(&a2_alias)),
                    ("createdAt", t(NOW)),
                ]),
            ),
            (
                own_reply.clone(),
                reply_to(&p1.to_string(), &p1.to_string()),
            ),
            (
                public_like.clone(),
                map(&[
                    ("$type", t(BSKY_LIKE)),
                    ("subject", sref(&carol_public)),
                    ("createdAt", t(NOW)),
                ]),
            ),
        ];
        // The order they're given in doesn't matter.
        for order in [records.to_vec(), records.iter().rev().cloned().collect()] {
            let stay = stays_private(&space, order.iter().map(|(u, v)| (u, v)));
            assert_eq!(
                stay,
                BTreeSet::from([
                    policy.clone(),
                    rules.clone(),
                    bobs.clone(),
                    a1.clone(),
                    a2.clone(),
                    like.clone()
                ])
            );
        }
        // Naming a record by another account that the client doesn't hold
        // (deleted, say) still stays; so does naming another space.
        let gone = at(DAN, BSKY_POST, "3mbpaaaaaaa2k").to_string();
        let elsewhere = private_space(BOB)
            .unwrap()
            .record(BOB, BSKY_POST, "3mbpaaaaaaa2k")
            .unwrap()
            .to_string();
        for target in [gone, elsewhere] {
            let r = [(own_reply.clone(), reply_to(&target, &p1.to_string()))];
            let stay = stays_private(&space, r.iter().map(|(u, v)| (u, v)));
            assert!(stay.contains(&own_reply), "{target}");
        }
    }

    fn approval_of(subject: &str) -> Map {
        map(&[
            ("$type", t(PRIVATE_APPROVAL)),
            ("subject", t(subject)),
            ("createdAt", t(NOW)),
        ])
    }

    #[test]
    fn approved_followers_are_the_owners_approvals() {
        let space = private_space(ALICE).unwrap();
        let at = |author: &str, rkey: &str| space.record(author, PRIVATE_APPROVAL, rkey).unwrap();
        // Bob twice, Carol once; Bob (a writer) approving Dan; Alice
        // "approving" herself; a malformed one; Dan approved in Bob's space.
        let bobs_space = private_space(BOB).unwrap();
        let in_bobs = bobs_space
            .record(BOB, PRIVATE_APPROVAL, "3mbqaaaaaaa2a")
            .unwrap();
        let mut records = vec![
            (at(ALICE, "3mbqaaaaaaa22"), approval_of(BOB)),
            (at(ALICE, "3mbqaaaaaaa23"), approval_of(BOB)),
            (at(ALICE, "3mbqaaaaaaa24"), approval_of(CAROL)),
            (at(BOB, "3mbqaaaaaaa25"), approval_of(DAN)),
            (at(ALICE, "3mbqaaaaaaa26"), approval_of(ALICE)),
            (at(ALICE, "3mbqaaaaaaa27"), approval_of("not a did")),
            (in_bobs, approval_of(DAN)),
            (
                space.record(ALICE, BSKY_POST, "3mbqaaaaaaa28").unwrap(),
                map(&[
                    ("$type", t(BSKY_POST)),
                    ("text", t("hi")),
                    ("createdAt", t(NOW)),
                ]),
            ),
        ];
        let set = |rs: &[(SpaceRecordUri, Map)]| {
            approved_followers(&space, rs.iter().map(|(u, v)| (u, v)))
        };
        assert_eq!(set(&records), BTreeSet::from([BOB.into(), CAROL.into()]));
        // Bob stays approved until his last approval goes.
        records.remove(0);
        assert!(set(&records).contains(BOB));
        records.remove(0);
        assert_eq!(set(&records), BTreeSet::from([CAROL.into()]));
        // Approvals stay inside when the owner goes public.
        let stay = stays_private(&space, records.iter().map(|(u, v)| (u, v)));
        assert!(stay.contains(&at(ALICE, "3mbqaaaaaaa24")));
        assert!(!stay.contains(&space.record(ALICE, BSKY_POST, "3mbqaaaaaaa28").unwrap()));
    }

    #[test]
    fn an_unfollow_stands_until_the_account_asks_again() {
        let space = private_space(ALICE).unwrap();
        let at = |rkey: &str| space.record(ALICE, PRIVATE_APPROVAL, rkey).unwrap();
        let key = |did: &str| (ALICE.to_owned(), did.to_owned());
        // Bob's approval A1 seen at 10; Carol's at 11; Dan's with no
        // sighting held.
        let mut records = vec![
            (at("3mbqaaaaaaa22"), approval_of(BOB), Some(10)),
            (at("3mbqaaaaaaa23"), approval_of(CAROL), Some(11)),
            (at("3mbqaaaaaaa24"), approval_of(DAN), None),
        ];
        let mut unfollows = BTreeMap::new();
        let run = |rs: &[(SpaceRecordUri, Map, Option<u64>)],
                   u: &BTreeMap<(String, String), Unfollowed>| {
            (
                approved_followers_since(&space, rs.iter().map(|(a, b, c)| (a, b, *c)), u),
                departed_approvals(&space, rs.iter().map(|(a, b, c)| (a, b, *c)), u),
            )
        };
        let plain = |rs: &[(SpaceRecordUri, Map, Option<u64>)]| {
            approved_followers(&space, rs.iter().map(|(a, b, _)| (a, b)))
        };
        // No unfollow on record: every approval counts, as
        // approved_followers, sighting or not, and nothing departs.
        let (set, gone) = run(&records, &unfollows);
        assert_eq!(set, plain(&records));
        assert_eq!(set, BTreeSet::from([BOB.into(), CAROL.into(), DAN.into()]));
        assert!(gone.is_empty());

        // Bob unfollows (standing). A1 still exists, and approved_followers
        // still names him; with unfollows applied he's out, and A1 departs.
        unfollows.insert(key(BOB), Unfollowed::Standing);
        let (set, gone) = run(&records, &unfollows);
        assert!(plain(&records).contains(BOB));
        assert_eq!(set, BTreeSet::from([CAROL.into(), DAN.into()]));
        assert_eq!(
            gone,
            BTreeMap::from([(BOB.to_owned(), vec!["3mbqaaaaaaa22".to_owned()])])
        );
        // Standing counts nothing, however late it's seen: an approval in
        // flight across the unfollow (A2, seen at 20), or the owner's
        // unasked re-approval (A3, seen at 30).
        records.push((at("3mbqaaaaaaa25"), approval_of(BOB), Some(20)));
        records.push((at("3mbqaaaaaaa26"), approval_of(BOB), Some(30)));
        let (set, gone) = run(&records, &unfollows);
        assert!(!set.contains(BOB));
        assert_eq!(
            gone[BOB],
            ["3mbqaaaaaaa22", "3mbqaaaaaaa25", "3mbqaaaaaaa26"]
        );

        // Bob asks again at 40: nothing seen before counts yet.
        unfollows.insert(key(BOB), Unfollowed::Requested(40));
        let (set, gone) = run(&records, &unfollows);
        assert!(!set.contains(BOB));
        assert_eq!(gone[BOB].len(), 3);
        // Alice approves anew (A4, seen at 41): he's back, and only the
        // three old keys depart; deleting them leaves him in.
        records.push((at("3mbqaaaaaaa27"), approval_of(BOB), Some(41)));
        let (set, gone) = run(&records, &unfollows);
        assert!(set.contains(BOB));
        assert_eq!(
            gone[BOB],
            ["3mbqaaaaaaa22", "3mbqaaaaaaa25", "3mbqaaaaaaa26"]
        );
        let listed = gone[BOB].clone();
        records.retain(|(u, _, _)| !listed.iter().any(|k| k == u.rkey()));
        let (set, gone) = run(&records, &unfollows);
        assert!(set.contains(BOB));
        assert!(gone.is_empty());
        // A request at the very moment of a sighting doesn't admit it: only
        // after.
        assert!(!Unfollowed::Requested(41).counts(Some(41)));
        assert!(Unfollowed::Requested(41).counts(Some(42)));

        // Bob unfollows again: A4 departs too. A listed key never counts
        // again, whatever comes next.
        unfollows.insert(key(BOB), Unfollowed::Standing);
        let (set, gone) = run(&records, &unfollows);
        assert!(!set.contains(BOB));
        assert_eq!(gone[BOB], ["3mbqaaaaaaa27"]);
        unfollows.insert(key(BOB), Unfollowed::Requested(50));
        assert!(!run(&records, &unfollows).0.contains(BOB));

        // An approval with no sighting fails closed once an unfollow is on
        // record: Dan, asked again, still isn't in.
        unfollows.insert(key(DAN), Unfollowed::Requested(5));
        let (set, gone) = run(&records, &unfollows);
        assert!(!set.contains(DAN));
        assert_eq!(gone[DAN], ["3mbqaaaaaaa24"]);

        // Another owner's unfollow of Carol doesn't apply in Alice's space;
        // nor does an approval in another space, or one by another author.
        let mut others = BTreeMap::new();
        others.insert((BOB.to_owned(), CAROL.to_owned()), Unfollowed::Standing);
        let bobs = private_space(BOB).unwrap();
        let mut rs = records.clone();
        rs.push((
            bobs.record(BOB, PRIVATE_APPROVAL, "3mbqaaaaaaa28").unwrap(),
            approval_of(DAN),
            Some(60),
        ));
        rs.push((
            space
                .record(BOB, PRIVATE_APPROVAL, "3mbqaaaaaaa29")
                .unwrap(),
            approval_of(DAN),
            Some(60),
        ));
        let (set, gone) = run(&rs, &others);
        assert!(set.contains(CAROL));
        assert!(gone.is_empty());
        let (set, _) = run(&rs, &unfollows);
        assert!(!set.contains(DAN));
    }

    #[test]
    fn who_feeds_a_timeline() {
        // Bob is an approved follower; Carol is admitted only because Alice
        // follows her; Dan follows Alice publicly and passes by #following.
        let inputs = Inputs {
            followers: vec![BOB],
            follows: vec![(ALICE, CAROL), (ALICE, DAN), (DAN, ALICE)],
            ..Inputs::default()
        };
        let r = rules(vec![Rule::ApprovedFollowers, Rule::Following]);
        let feeds_ =
            |v: &str, r: Option<&Rules>, i: &Inputs, c: &Ctx| feeds(Some(v), ALICE, r, i, c);
        let follows_ = |v: &str, r: Option<&Rules>, i: &Inputs, c: &Ctx| {
            private_following(Some(v), ALICE, r, i, c)
        };
        // The owner feeds itself, whatever its rules, but isn't "following".
        assert!(feeds_(ALICE, Some(&rules(vec![])), &inputs, &OK));
        assert!(!follows_(ALICE, Some(&r), &inputs, &OK));
        // An approved follower.
        assert!(follows_(BOB, Some(&r), &inputs, &OK));
        assert!(feeds_(BOB, Some(&r), &inputs, &OK));
        // Admitted only by #following: it may see, but isn't fed.
        assert!(sees(CAROL, Some(&r), &inputs, &OK));
        assert!(!follows_(CAROL, Some(&r), &inputs, &OK));
        assert!(!feeds_(CAROL, Some(&r), &inputs, &OK));
        // A public follower who may see.
        assert!(!follows_(DAN, Some(&r), &inputs, &OK));
        assert!(feeds_(DAN, Some(&r), &inputs, &OK));
        // A public follow alone grants nothing: Dan outside the rules.
        let only_followers = rules(vec![Rule::ApprovedFollowers]);
        assert!(!feeds_(DAN, Some(&only_followers), &inputs, &OK));
        // Rules without #approvedFollowers: Bob's approval makes him neither
        // a follower nor admitted.
        let only_following = rules(vec![Rule::Following]);
        assert!(!follows_(BOB, Some(&only_following), &inputs, &OK));
        assert!(!feeds_(BOB, Some(&only_following), &inputs, &OK));
        // No rules record: approved followers alone.
        assert!(follows_(BOB, None, &inputs, &OK));
        assert!(!feeds_(DAN, None, &inputs, &OK));
        // Unfollowed: the app's approved_follower answers no.
        let unfollowed = Inputs {
            followers: vec![],
            ..Inputs::default()
        };
        assert!(!feeds_(BOB, Some(&r), &unfollowed, &OK));
        // Blocked either way, or list-blocked: not fed, follower or not.
        let blocked = Ctx {
            blocked: vec![(BOB, ALICE), (ALICE, DAN)],
            inactive: vec![],
        };
        assert!(!feeds_(BOB, Some(&r), &inputs, &blocked));
        assert!(!follows_(BOB, Some(&r), &inputs, &blocked));
        assert!(!feeds_(DAN, Some(&r), &inputs, &blocked));
        let lb = Inputs {
            followers: vec![BOB],
            list_blocks: vec![(ALICE, BOB)],
            ..Inputs::default()
        };
        assert!(!feeds_(BOB, Some(&r), &lb, &OK));
        // Unknown answers fail closed.
        let unsure = Inputs {
            followers: vec![BOB],
            follows: vec![(DAN, ALICE)],
            unknown: vec![BOB, DAN],
            ..Inputs::default()
        };
        assert!(!feeds_(BOB, Some(&r), &unsure, &OK));
        assert!(!feeds_(DAN, Some(&r), &unsure, &OK));
        // Signed out: nothing.
        assert!(!feeds(None, ALICE, Some(&r), &inputs, &OK));
    }

    #[test]
    fn sort_at_is_the_earlier_of_created_and_first_seen() {
        // 2025-01-14T10:00:00Z
        let seen: i64 = 1_736_848_800_000;
        // Moved or backdated: its createdAt.
        assert_eq!(
            sort_at("2025-01-04T10:00:00.000Z", seen),
            seen - 10 * 86_400_000
        );
        // Future-dated: its first sighting, so it doesn't jump to the top.
        assert_eq!(sort_at("2030-01-01T00:00:00Z", seen), seen);
        // Offsets and fractions are honored.
        assert_eq!(sort_at("2025-01-14T15:29:59.250+05:30", seen), seen - 750);
        assert_eq!(sort_at("2025-01-14T10:00:00.000000Z", seen), seen);
        // Unparseable: its first sighting.
        for bad in ["", "yesterday", "2025-01-14", "2025-01-14T10:00:00"] {
            assert_eq!(sort_at(bad, seen), seen, "{bad:?}");
        }
        // Formatting, and the round trip.
        assert_eq!(datetime_ms(seen), "2025-01-14T10:00:00.000Z");
        assert_eq!(datetime_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(datetime_ms(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(datetime_ms(951_782_400_123), "2000-02-29T00:00:00.123Z");
        for ms in [
            0,
            seen,
            seen + 86_399_999,
            951_782_400_123,
            4_102_444_800_000,
        ] {
            assert_eq!(sort_at(&datetime_ms(ms), i64::MAX), ms);
        }
    }

    fn mention_facets(dids: &[&str]) -> Value {
        let features = dids
            .iter()
            .map(|d| {
                Value::Map(map(&[
                    ("$type", t("app.bsky.richtext.facet#mention")),
                    ("did", t(d)),
                ]))
            })
            .collect();
        Value::Array(vec![Value::Map(map(&[
            (
                "index",
                Value::Map(map(&[
                    ("byteStart", Value::Integer(0)),
                    ("byteEnd", Value::Integer(2)),
                ])),
            ),
            ("features", Value::Array(features)),
        ]))])
    }

    fn with(mut m: Map, k: &str, v: Value) -> Map {
        m.insert(k.to_owned(), v);
        m
    }

    fn quoting(uri: &str) -> Value {
        Value::Map(map(&[
            ("$type", t("app.bsky.embed.record")),
            ("record", sref(uri)),
        ]))
    }

    fn targets(uri: &SpaceRecordUri, v: &Map) -> Vec<(String, &'static str, Option<String>)> {
        notify_targets(uri, v)
            .into_iter()
            .map(|n| {
                let s = n.reason_subject.map(|s| match s {
                    Target::Hidden(u) => u.to_string(),
                    Target::Public(p) => p.to_string(),
                });
                (n.recipient, n.reason.as_str(), s)
            })
            .collect()
    }

    #[test]
    fn the_owners_answer_to_a_public_reply_sits_under_it() {
        // Alice is private. Carol replies publicly to Alice's post O, by its
        // alias; Alice answers Carol in her private space. In O's thread,
        // Carol's public reply is a node under O, and Alice's answer is under
        // Carol's reply, not under O.
        let space = private_space(ALICE).unwrap();
        let o = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa21").unwrap();
        let o_alias = format!("at://{ALICE}/{BSKY_POST}/3mbpaaaaaaa21");
        let carols = format!("at://{CAROL}/{BSKY_POST}/3mbpaaaaaaa2c");
        let held = |u: &SpaceRecordUri| *u == o;
        let answer_uri = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa2d").unwrap();
        let answer = match validate_private_record(&answer_uri, &reply_to(&carols, &o.to_string()))
        {
            Ok(Some(PrivateRecord::Post(p))) => p,
            other => panic!("{other:?}"),
        };
        let public = Target::parse(&carols).unwrap();
        let o_node = Target::Hidden(o.clone());
        assert!(is_reply_to(&space, &public, &answer, held));
        assert!(!is_reply_to(&space, &o_node, &answer, held));
        // Bob's reply to O by its alias is under O, in either form.
        let bobs_uri = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        let bobs = match validate_private_record(&bobs_uri, &reply_to(&o_alias, &o_alias)) {
            Ok(Some(PrivateRecord::Post(p))) => p,
            other => panic!("{other:?}"),
        };
        assert!(is_reply_to(&space, &o_node, &bobs, held));
        assert!(is_reply_to(
            &space,
            &Target::parse(&o_alias).unwrap(),
            &bobs,
            held
        ));
        assert!(!is_reply_to(&space, &public, &bobs, held));
    }

    #[test]
    fn who_each_record_notifies() {
        let space = private_space(ALICE).unwrap();
        let at = |author: &str, coll: &str, rkey: &str| space.record(author, coll, rkey).unwrap();
        let s = |x: &str| Some(x.to_owned());
        let p = at(ALICE, BSKY_POST, "3mbpaaaaaaa22");
        let ps = p.to_string();
        let post = || {
            map(&[
                ("$type", t(BSKY_POST)),
                ("text", t("hi")),
                ("createdAt", t(NOW)),
            ])
        };

        // Alice mentions Bob twice, Carol, herself, and a DID that isn't one:
        // Bob and Carol, once each, in order.
        let v = with(
            post(),
            "facets",
            mention_facets(&[BOB, CAROL, BOB, ALICE, "did:nope"]),
        );
        // mentions keeps the author; notify_targets leaves it out.
        assert_eq!(mentions(&v), vec![BOB, CAROL, ALICE]);
        assert_eq!(
            targets(&p, &v),
            vec![
                (BOB.to_owned(), "mention", None),
                (CAROL.to_owned(), "mention", None)
            ]
        );
        // Other features and no facets: nothing.
        let link = Value::Array(vec![Value::Map(map(&[(
            "features",
            Value::Array(vec![Value::Map(map(&[
                ("$type", t("app.bsky.richtext.facet#link")),
                ("did", t(BOB)),
            ]))]),
        )]))]);
        assert!(mentions(&with(post(), "facets", link)).is_empty());
        assert!(mentions(&post()).is_empty());

        // Bob replies to Alice's post, mentioning her: one reply, to Alice.
        let b = at(BOB, BSKY_POST, "3mbpaaaaaaa2e");
        let bv = with(reply_to(&ps, &ps), "facets", mention_facets(&[ALICE]));
        assert_eq!(targets(&b, &bv), vec![(ALICE.to_owned(), "reply", s(&ps))]);

        // Carol replies to Bob's reply, quotes Alice's post and mentions Bob
        // and Dan: a reply to Bob (the parent) and to Alice (the root); the
        // quote and Bob's mention fold into those; Dan is mentioned.
        let c = at(CAROL, BSKY_POST, "3mbpaaaaaaa2f");
        let cv = with(
            with(reply_to(&b.to_string(), &ps), "embed", quoting(&ps)),
            "facets",
            mention_facets(&[BOB, DAN]),
        );
        assert_eq!(
            targets(&c, &cv),
            vec![
                (BOB.to_owned(), "reply", s(&b.to_string())),
                (ALICE.to_owned(), "reply", s(&ps)),
                (DAN.to_owned(), "mention", None),
            ]
        );

        // Alice quotes Dan's public post: a quote. A public list: nothing.
        let dans = format!("at://{DAN}/app.bsky.feed.post/3mbpaaaaaaa2h");
        let q = at(ALICE, BSKY_POST, "3mbpaaaaaaa2i");
        assert_eq!(
            targets(&q, &with(post(), "embed", quoting(&dans))),
            vec![(DAN.to_owned(), "quote", s(&dans))]
        );
        let list = format!("at://{DAN}/app.bsky.graph.list/3mbpaaaaaaa2j");
        assert!(targets(&q, &with(post(), "embed", quoting(&list))).is_empty());
        // Her own reply in her own thread: nobody.
        let own = at(ALICE, BSKY_POST, "3mbpaaaaaaa2k");
        assert!(targets(&own, &reply_to(&ps, &ps)).is_empty());

        // Bob likes Alice's post by its public alias, and reposts it.
        let alias = public_uri(&p).unwrap().to_string();
        let subject = |coll: &str| {
            map(&[
                ("$type", t(coll)),
                ("subject", sref(&alias)),
                ("createdAt", t(NOW)),
            ])
        };
        let like = at(BOB, BSKY_LIKE, "3mbpaaaaaaa2l");
        assert_eq!(
            targets(&like, &subject(BSKY_LIKE)),
            vec![(ALICE.to_owned(), "like", s(&alias))]
        );
        let repost = at(BOB, umbrae_lexicons::BSKY_REPOST, "3mbpaaaaaaa2m");
        assert_eq!(
            targets(&repost, &subject(umbrae_lexicons::BSKY_REPOST)),
            vec![(ALICE.to_owned(), "repost", s(&alias))]
        );
        // A record that doesn't validate, or a gate, notifies nobody.
        let bad = with(subject(BSKY_LIKE), "$type", t(BSKY_POST));
        assert!(targets(&like, &bad).is_empty());
        let rules_uri = at(ALICE, PRIVATE_RULES, "self");
        assert!(targets(&rules_uri, &post()).is_empty());
        // Every reason's string.
        let all = [
            (NotifyReason::Mention, "mention"),
            (NotifyReason::Reply, "reply"),
            (NotifyReason::Quote, "quote"),
            (NotifyReason::Like, "like"),
            (NotifyReason::Repost, "repost"),
            (NotifyReason::FollowRequest, "follow-request"),
            (NotifyReason::FollowApproved, "follow-approved"),
        ];
        for (r, want) in all {
            assert_eq!(r.as_str(), want);
        }
    }

    #[test]
    fn subjects_map_to_where_they_live_now() {
        let space = private_space(ALICE).unwrap();
        let held = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa22").unwrap();
        let gone = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa23").unwrap();
        let bobs = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        let is_held = |u: &SpaceRecordUri| *u == held || *u == bobs;
        let public = |u: &SpaceRecordUri| Target::Public(public_uri(u).unwrap());
        let cur = |t: &Target| current_subject(&space, t, is_held);
        // The owner's alias of a held record: its at:space form.
        assert_eq!(cur(&public(&held)), Some(Target::Hidden(held.clone())));
        // The owner's at:space record that isn't held (moved back out, or
        // deleted): its public form.
        assert_eq!(cur(&Target::Hidden(gone.clone())), Some(public(&gone)));
        // Held records stay; the owner's alias of an unheld one stays public.
        assert_eq!(
            cur(&Target::Hidden(held.clone())),
            Some(Target::Hidden(held.clone()))
        );
        assert_eq!(
            cur(&Target::Hidden(bobs.clone())),
            Some(Target::Hidden(bobs.clone()))
        );
        assert_eq!(cur(&public(&gone)), Some(public(&gone)));
        // Another account's at:space record that isn't held: nothing.
        let carols = space.record(CAROL, BSKY_POST, "3mbpaaaaaaa2f").unwrap();
        assert_eq!(cur(&Target::Hidden(carols)), None);
        // Someone else's public record: as named.
        let dans = Target::Public(
            PublicUri::parse(&format!("at://{DAN}/app.bsky.feed.post/3mbpaaaaaaa2h")).unwrap(),
        );
        assert_eq!(cur(&dans), Some(dans.clone()));
    }

    #[test]
    fn a_notification_shows_only_to_whom_the_record_shows() {
        let space = private_space(ALICE).unwrap();
        let alices = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa22").unwrap();
        let bobs = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        // Bob is an approved follower; Carol is outside the rules.
        let inputs = Inputs {
            followers: vec![BOB],
            ..Inputs::default()
        };
        let shown =
            |r: &str, u: &SpaceRecordUri, i: &Inputs, c: &Ctx| notification_shown(r, u, None, i, c);
        // Admitted: Bob is notified of Alice's post; Alice of Bob's reply.
        assert!(shown(BOB, &alices, &inputs, &OK));
        assert!(shown(ALICE, &bobs, &inputs, &OK));
        // Not admitted: Carol gets nothing, whatever the record names.
        assert!(!shown(CAROL, &alices, &inputs, &OK));
        // Nobody of their own record.
        assert!(!shown(ALICE, &alices, &inputs, &OK));
        assert!(!shown(BOB, &bobs, &inputs, &OK));
        // Lost access since (approval gone, or unfollowed): nothing, and
        // Bob's reply no longer reaches Alice either.
        let gone = Inputs::default();
        assert!(!shown(BOB, &alices, &gone, &OK));
        assert!(!shown(ALICE, &bobs, &gone, &OK));
        // Admitted again: back.
        assert!(shown(BOB, &alices, &inputs, &OK));
        // A block either way, hidden ones folded in: nothing, never a notice.
        let blocked = Ctx {
            blocked: vec![(ALICE, BOB)],
            inactive: vec![],
        };
        assert_eq!(
            private_read(Some(BOB), &alices, None, &inputs, &blocked),
            PrivateRead::Blocked
        );
        assert!(!shown(BOB, &alices, &inputs, &blocked));
        assert!(!shown(ALICE, &bobs, &inputs, &blocked));
        let lb = Inputs {
            followers: vec![BOB],
            list_blocks: vec![(BOB, ALICE)],
            ..Inputs::default()
        };
        assert!(!shown(BOB, &alices, &lb, &OK));
        // An inactive author, the owner included: nothing.
        let alice_out = Ctx {
            blocked: vec![],
            inactive: vec![ALICE],
        };
        assert!(!shown(BOB, &alices, &inputs, &alice_out));
        let bob_out = Ctx {
            blocked: vec![],
            inactive: vec![BOB],
        };
        assert!(!shown(ALICE, &bobs, &inputs, &bob_out));
        // Unknown answers fail closed.
        let unsure = Inputs {
            followers: vec![BOB],
            unknown: vec![BOB],
            ..Inputs::default()
        };
        assert!(!shown(BOB, &alices, &unsure, &OK));
    }

    #[test]
    fn follow_notifications() {
        let inputs = Inputs {
            followers: vec![BOB],
            ..Inputs::default()
        };
        // A request shows to the owner unless a block runs either way or
        // the requester is inactive.
        assert!(follow_request_shown(ALICE, CAROL, &inputs, &OK));
        assert!(!follow_request_shown(ALICE, ALICE, &inputs, &OK));
        for c in [
            Ctx {
                blocked: vec![(ALICE, CAROL)],
                inactive: vec![],
            },
            Ctx {
                blocked: vec![(CAROL, ALICE)],
                inactive: vec![],
            },
            Ctx {
                blocked: vec![],
                inactive: vec![CAROL],
            },
        ] {
            assert!(!follow_request_shown(ALICE, CAROL, &inputs, &c));
        }
        let lb = Inputs {
            list_blocks: vec![(CAROL, ALICE)],
            ..Inputs::default()
        };
        assert!(!follow_request_shown(ALICE, CAROL, &lb, &OK));
        // An approval shows to a follower who follows now, while the owner
        // is active.
        assert!(follow_approved_shown(BOB, ALICE, None, &inputs, &OK));
        assert!(!follow_approved_shown(CAROL, ALICE, None, &inputs, &OK));
        assert!(!follow_approved_shown(ALICE, ALICE, None, &inputs, &OK));
        assert!(!follow_approved_shown(
            BOB,
            ALICE,
            None,
            &Inputs::default(),
            &OK
        ));
        let alice_out = Ctx {
            blocked: vec![],
            inactive: vec![ALICE],
        };
        assert!(!follow_approved_shown(
            BOB, ALICE, None, &inputs, &alice_out
        ));
        // Rules without #approvedFollowers: not following, so none.
        let only_following = rules(vec![Rule::Following]);
        assert!(!follow_approved_shown(
            BOB,
            ALICE,
            Some(&only_following),
            &inputs,
            &OK
        ));
    }

    #[test]
    fn read_by_the_apps_own_clock() {
        // 2025-01-14T10:00:00Z
        let seen: i64 = 1_736_848_800_000;
        let min = 60_000;
        // No seenAt: unread.
        assert!(!is_read(Some(seen - 100 * min), seen - 100 * min, None));
        // Seen before seenAt: read.
        assert!(is_read(Some(seen - min), seen - min, Some(seen)));
        assert!(is_read(Some(seen), seen, Some(seen)));
        // A late arrival: created before seenAt, first seen after: unread.
        assert!(!is_read(Some(seen - 5 * min), seen + min, Some(seen)));
        // Within the grace, but not beyond it: a moved history is read.
        assert!(!is_read(Some(seen - 59 * min), seen + min, Some(seen)));
        assert!(is_read(Some(seen - 61 * min), seen + min, Some(seen)));
        assert!(is_read(
            Some(seen - 365 * 24 * 60 * min),
            seen + min,
            Some(seen)
        ));
        // New after seenAt: unread; an unparseable createdAt counts as the
        // first sighting.
        assert!(!is_read(Some(seen + min), seen + min, Some(seen)));
        assert!(!is_read(None, seen + min, Some(seen)));
        assert!(is_read(None, seen - min, Some(seen)));
        // A follow reason: its time as both.
        assert!(!is_read(Some(seen + 1), seen + 1, Some(seen)));
        assert!(is_read(Some(seen), seen, Some(seen)));
        // Extremes don't overflow.
        assert!(is_read(Some(i64::MIN), i64::MAX, Some(i64::MIN)));
        assert!(!is_read(Some(i64::MAX), i64::MAX, Some(i64::MIN)));

        // seenAt only moves forward, and never past the app's clock.
        assert_eq!(advance_seen(None, seen, seen + min), seen);
        assert_eq!(advance_seen(Some(seen), seen - min, seen + min), seen);
        assert_eq!(advance_seen(Some(seen), seen + 1, seen + min), seen + 1);
        assert_eq!(
            advance_seen(Some(seen), seen + 10 * min, seen + min),
            seen + min
        );
        assert_eq!(advance_seen(None, i64::MAX, seen), seen);
        // Parsing.
        assert_eq!(parse_datetime_ms("2025-01-14T10:00:00.000Z"), Some(seen));
        assert_eq!(
            parse_datetime_ms("2025-01-14T11:00:00.500+01:00"),
            Some(seen + 500)
        );
        assert_eq!(parse_datetime_ms("yesterday"), None);
        assert_eq!(parse_datetime_ms(&datetime_ms(seen + 7)), Some(seen + 7));
    }

    #[test]
    fn going_public_rewrites_the_owners_references() {
        let space = private_space(ALICE).unwrap();
        let p1 = space.record(ALICE, BSKY_POST, "3mbpaaaaaaa22").unwrap();
        let reply = reply_to(&p1.to_string(), &p1.to_string());
        let out = going_public_value(&space, &reply).unwrap();
        let public = public_uri(&p1).unwrap().to_string();
        assert_eq!(out, reply_to(&public, &public));
        assert!(!leaks_hidden(&Value::Map(out)));
        // Already public references are left as they are.
        let carol = format!("at://{CAROL}/{BSKY_POST}/3mbpaaaaaaa25");
        let plain = reply_to(&carol, &carol);
        assert_eq!(going_public_value(&space, &plain), Some(plain));
        // A reference to another account's record in the space can't go
        // public: that record stays, and so does this one.
        let bobs = space.record(BOB, BSKY_POST, "3mbpaaaaaaa2e").unwrap();
        assert_eq!(
            going_public_value(&space, &reply_to(&bobs.to_string(), &p1.to_string())),
            None
        );
    }

    #[test]
    fn the_scopes_parse() {
        let owner = "space:tools.umbrae.private?collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.threadgate&collection=app.bsky.feed.postgate&collection=tools.umbrae.private.rules&collection=tools.umbrae.private.approval&manage=create&manage=update&manage=delete";
        let others = "space:tools.umbrae.private?authority=*&collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.postgate";
        for s in [owner, others] {
            assert!(SpacePermission::parse(s).is_some(), "{s}");
        }
        // Only the owner's scope writes approvals.
        let writes_approvals = |s: &str| {
            SpacePermission::parse(s)
                .and_then(|p| p.collection)
                .is_some_and(|c| {
                    c.iter()
                        .any(|x| matches!(x, umbrae_core::scope::Pattern::Is(n) if n == PRIVATE_APPROVAL))
                })
        };
        assert!(writes_approvals(owner));
        assert!(!writes_approvals(others));
    }
}
