//! The rules every app method follows, and community reading.
//!
//! An app that serves or manages Umbrae spaces answers the
//! `tools.umbrae.*` methods at one service entry in its DID document
//! (`#umbrae_app` by convention; [`umbrae_lexicons::APP_SERVICE_ID`]), with
//! atproto service auth through the caller's PDS. These are the parts of the
//! shared conventions that are rules rather than plumbing:
//!
//! - **Admission:** every method may answer `NotAdmitted` (403) for an
//!   account the app doesn't serve at all, bans included; `NotAllowed` stays
//!   for an admitted caller lacking a role.
//! - **Not found:** a method that names one object answers its
//!   `<Object>NotFound` when the object is missing or the caller may not see
//!   it, with the same bytes. Batches never error per item. Filters
//!   (`actor`, `collection`) only narrow: one nothing matches gives an empty
//!   page, never a not-found.
//! - **Paging** ([`fill_page`]): a cursor is a position only, and
//!   everything is checked again on every page. A full page carries a plain
//!   cursor, the position of the last item returned; a short page carries
//!   one only when the app stopped at its own work bound, and that cursor is
//!   sealed ([`cursor_string`]), since it may name an item left out. A
//!   malformed or unopenable cursor is `InvalidRequest`. Limits refuse, never
//!   clamp ([`page_limit`]).
//! - **Ordering** ([`Position`]): `(sortAt, uri)`, descending, with `sortAt`
//!   as [`crate::private::sort_at`] defines it.
//! - **What a view may name:** an answer names a hidden record's URI only
//!   when the caller supplied it, or may see that record now. So placeholders
//!   ([`crate::community::referenced_post`]) carry no URI, served values have
//!   every reference the viewer can't follow removed ([`redact_value`]), and
//!   a cursor that may encode an item left out is sealed.
//!
//! Community reading (`tools.umbrae.community.getTimeline` and the rest) is
//! served by the community's app from the writers' community spaces, under
//! the visibility rules of [`crate::access`] and [`crate::community`]. Two
//! rules are specific to it:
//! - **Roots are derived, not claimed** ([`derive_root`]): threadgates,
//!   `hiddenReplies` and thread assembly use the root the app derives along
//!   the chain of parents, which it keeps by URI after a post is gone. No
//!   served post replies to a public one: validation refuses it in every
//!   `tools.umbrae.space` space.
//! - **Blocks filter only for their two parties.** A third party sees no
//!   difference; counts are the community's, unaffected by any block.
//!   [`reply_disabled`] says when the viewer can't reply.

use crate::access::{can_view_record, can_view_space, SpaceState, ViewContext};
use crate::community::Role;
use crate::private::{datetime_ms, sort_at};
use crate::space::{is_community_space, is_only_me};
use std::collections::BTreeMap;
use umbrae_core::cursor;
use umbrae_core::drisl::Value;
use umbrae_core::uri::{is_space_uri, is_valid_tid, SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    PublicUri, ReplyRule, Threadgate, BSKY_LIKE, BSKY_POST, BSKY_POSTGATE, BSKY_REPOST,
    BSKY_THREADGATE, EVERYONE_SKEY, FOLLOWERS_SKEY, PRIVATE_APPROVAL, PRIVATE_RULES, SPACE_TYPE,
};

type Map = BTreeMap<String, Value>;

/// A list's `limit` when the caller gives none.
pub const LIMIT_DEFAULT: i64 = 50;
/// The largest `limit` on any list.
pub const LIMIT_MAX: i64 = 100;
/// The most URIs in a `getRecords` batch.
pub const MAX_RECORDS: usize = 25;
/// `getPostThread`'s `depth`: 0 to 10, default 6.
pub const THREAD_DEPTH: (i64, i64, i64) = (0, 10, 6);
/// `getPostThread`'s `parentHeight`: 0 to 100, default 80.
pub const THREAD_PARENT_HEIGHT: (i64, i64, i64) = (0, 100, 80);
/// The most direct replies under one thread node; past it, `moreReplies`.
pub const MAX_REPLIES_PER_NODE: usize = 50;

/// A bounded integer parameter: `default` when absent, `None` when out of
/// `min..=max`, which the method answers `InvalidRequest`. Never clamped.
pub fn bounded(value: Option<i64>, min: i64, max: i64, default: i64) -> Option<i64> {
    match value {
        None => Some(default),
        Some(v) if (min..=max).contains(&v) => Some(v),
        Some(_) => None,
    }
}

/// A list's `limit`: 1 to 100, default 50; `None` (`InvalidRequest`) out of
/// range.
pub fn page_limit(limit: Option<i64>) -> Option<usize> {
    bounded(limit, 1, LIMIT_MAX, LIMIT_DEFAULT).and_then(|v| usize::try_from(v).ok())
}

/// An item's place in a list: `(sortAt, uri)`. The derived order is
/// ascending; lists run descending, newest first, so sort with
/// `b.cmp(a)`, and the next page holds the items [`Position::is_after`]
/// the cursor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// `sortAt`, in Unix milliseconds.
    pub sort_at_ms: i64,
    pub uri: String,
}

impl Position {
    /// A record's position, from its `createdAt` and the app's first
    /// sighting of it by URI ([`sort_at`]). A repost sorts by its own
    /// record.
    pub fn of(created_at: &str, first_seen_ms: i64, uri: &str) -> Self {
        Self {
            sort_at_ms: sort_at(created_at, first_seen_ms),
            uri: uri.to_owned(),
        }
    }

    /// `sortAt` as served: UTC, to the millisecond.
    pub fn sort_at(&self) -> String {
        datetime_ms(self.sort_at_ms)
    }

    /// Whether this item comes after `cursor` in a descending list: the
    /// next page starts with the first such item.
    pub fn is_after(&self, cursor: &Position) -> bool {
        self < cursor
    }

    /// The bytes a cursor carries.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.sort_at_ms.to_be_bytes().to_vec();
        out.extend_from_slice(self.uri.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let (ms, uri) = bytes.split_at(8);
        Some(Self {
            sort_at_ms: i64::from_be_bytes(ms.try_into().ok()?),
            uri: String::from_utf8(uri.to_vec()).ok()?,
        })
    }
}

/// The cursor a page carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextCursor<P> {
    /// A full page: the position of the last item returned.
    Plain(P),
    /// A short page, stopped at the app's work bound: the last position
    /// examined, which may be an item left out. Always sealed.
    Sealed(P),
}

/// One page of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T, P> {
    pub items: Vec<T>,
    /// `None`: this page is the end.
    pub cursor: Option<NextCursor<P>>,
}

/// Fill a page from `candidates`, in list order from just after the
/// cursor: each is its position and the item the caller gets, or `None`
/// where the caller is shown nothing (filtered out, live). The app keeps
/// reading past filtered candidates, so a cursor's presence never depends on
/// what the caller can't see, until it has `limit` items or has examined
/// `work_bound` candidates (at least `limit`).
///
/// - `limit` items: a plain cursor at the last item returned, whether or not
///   anything follows;
/// - stopped at the work bound with candidates left: a sealed cursor at the
///   last position examined;
/// - otherwise the end: no cursor.
pub fn fill_page<T, P: Clone>(
    candidates: impl IntoIterator<Item = (P, Option<T>)>,
    limit: usize,
    work_bound: usize,
) -> Page<T, P> {
    let bound = work_bound.max(limit);
    let mut it = candidates.into_iter().peekable();
    let mut items = Vec::new();
    let mut examined = 0;
    let mut last_returned = None;
    let mut last_examined = None;
    while items.len() < limit {
        if examined >= bound {
            if it.peek().is_some() {
                return Page {
                    items,
                    cursor: last_examined.map(NextCursor::Sealed),
                };
            }
            break;
        }
        let Some((pos, item)) = it.next() else {
            break;
        };
        examined += 1;
        if let Some(t) = item {
            items.push(t);
            last_returned = Some(pos.clone());
        }
        last_examined = Some(pos);
    }
    let cursor = if limit > 0 && items.len() == limit {
        last_returned.map(NextCursor::Plain)
    } else {
        None
    };
    Page { items, cursor }
}

/// The wire form of a page's cursor for `caller` at `method`: plain, or
/// sealed with the app's `secret` ([`umbrae_core::cursor`]).
pub fn cursor_string(
    secret: &[u8],
    caller: &str,
    method: &str,
    next: &NextCursor<Position>,
) -> Option<String> {
    match next {
        NextCursor::Plain(p) => cursor::plain(&p.to_bytes()),
        NextCursor::Sealed(p) => cursor::seal(secret, caller, method, &p.to_bytes()),
    }
}

/// The position in a cursor `caller` presents to `method`. `None` is
/// `InvalidRequest`: malformed, or sealed for anyone or anything else. Used
/// with other parameters than the page it came from, it's still only a
/// position.
pub fn open_cursor(secret: &[u8], caller: &str, method: &str, s: &str) -> Option<Position> {
    Position::from_bytes(&cursor::open(secret, caller, method, s)?)
}

/// A post's derived root (`tools.umbrae.community` threads):
/// - the post itself for a top-level post (`claimed_root` is `None`: it
///   has no `reply`);
/// - else its parent's derived root, `parent_root`, when the app knows it
///   (it keeps each post's derived root by URI, after the post is gone);
/// - else the root the post names: the claim counts only where the chain
///   breaks, at a parent the app never saw.
///
/// Threadgates, `hiddenReplies`, thread assembly, `#replyContext.root` and
/// [`redact_value`] use this, so a reply naming a stand-in or false root
/// never escapes the real root's gate, and nor does any reply below it.
///
/// In Umbrae spaces no served chain reaches a public record: validation
/// refuses a reply to one, so "a parent the app never saw" is always a
/// hidden one, and a derived root is never a public record. A post refused
/// by validation counts as never seen. An app upgrading to 0.11.0
/// re-validates the posts it holds, drops the refused ones with their kept
/// roots, discards every kept root that names a public record, and derives
/// them again, parent before child.
pub fn derive_root(post: &str, claimed_root: Option<&str>, parent_root: Option<&str>) -> String {
    match claimed_root {
        None => post.to_owned(),
        Some(claimed) => parent_root.unwrap_or(claimed).to_owned(),
    }
}

/// `#postView.viewer.replyDisabled`: the viewer can't reply to the post. It
/// isn't a writer of the community (a reader, or not a member), a threadgate
/// stops it, or the post's root or parent is a block notice
/// (`#blockedPost`) for it, as replies are disabled under a block. The root's
/// author is always admitted by its own gate ([`gate_admits`]), which the
/// caller computes `gate_refuses` with.
pub fn reply_disabled(role: Option<Role>, gate_refuses: bool, blocked_above: bool) -> bool {
    role != Some(Role::Writer) || gate_refuses || blocked_above
}

/// A rule kind in `#replyGate.allow`: what a threadgate's rule is, never its
/// input (no list key, no account).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReplyKind {
    Mention,
    Following,
    Follower,
    List,
}

impl ReplyKind {
    /// The `allow` string.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplyKind::Mention => "mention",
            ReplyKind::Following => "following",
            ReplyKind::Follower => "follower",
            ReplyKind::List => "list",
        }
    }

    /// A rule's kind.
    pub fn of(rule: &ReplyRule) -> Option<Self> {
        match rule {
            ReplyRule::Mention => Some(ReplyKind::Mention),
            ReplyRule::Following => Some(ReplyKind::Following),
            ReplyRule::Follower => Some(ReplyKind::Follower),
            ReplyRule::List(_) => Some(ReplyKind::List),
            _ => None,
        }
    }

    /// Whether a rule of this kind can admit anyone in `space`: in a
    /// community space, `follower` and `list` admit nobody.
    pub fn admits_in(self, space: &SpaceRef) -> bool {
        !(is_community_space(space) && matches!(self, ReplyKind::Follower | ReplyKind::List))
    }
}

/// `#replyGate.allow` for a root post governed by `gate` in `space`: the
/// gate's rule kinds, deduplicated, in order of first appearance, minus the
/// kinds that admit nobody there ([`ReplyKind::admits_in`]). `None` when the
/// gate has no `allow` (anyone who may see the post may reply), so no
/// `replyGate` is served. An empty list means nobody but the root's author.
/// Serve it only on the root, only to a viewer who may see it, and never
/// for a placeholder or on the private surface, where gates are the
/// client's.
pub fn effective_reply_kinds(space: &SpaceRef, gate: &Threadgate) -> Option<Vec<ReplyKind>> {
    let rules = gate.allow.as_ref()?;
    let mut out = Vec::new();
    for k in rules.iter().filter_map(ReplyKind::of) {
        if k.admits_in(space) && !out.contains(&k) {
            out.push(k);
        }
    }
    Some(out)
}

/// Whether a root's threadgate admits `viewer` as a replier, for
/// enforcement and for `replyDisabled` alike, so the bit always matches
/// what the app enforces:
/// - no gate, or a gate without `allow`: yes;
/// - the root's author: always, by its own gate;
/// - otherwise some rule passes, by `passes` (the app's evaluation with
///   the inputs it holds, which answers false for an input it can't
///   evaluate or whose copy isn't fresh); in a community space, `follower`
///   and `list` rules admit nobody whatever `passes` says.
///
/// Rule types the reader doesn't know never reach here: validation drops
/// them, so they admit nobody.
pub fn gate_admits(
    viewer: &str,
    root: &SpaceRecordUri,
    gate: Option<&Threadgate>,
    passes: impl Fn(&ReplyRule) -> bool,
) -> bool {
    let Some(rules) = gate.and_then(|g| g.allow.as_ref()) else {
        return true;
    };
    viewer == root.author()
        || rules
            .iter()
            .any(|r| ReplyKind::of(r).is_some_and(|k| k.admits_in(root.space())) && passes(r))
}

/// What an app knows of a public post's `app.bsky.feed.postgate`, for a
/// hidden quote of it. Read from public data the app holds (its own index,
/// or the AppView at the quote's ingest), never from the quoted author's
/// PDS on demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicPostgate {
    /// No postgate, or one without `#disableRule`.
    None,
    /// `#disableRule`: quoting is off.
    Disabled,
    /// Not known yet: treated as disabled (fail closed).
    Unknown,
}

impl PublicPostgate {
    /// Whether a hidden quote of the post is detached: served with its
    /// `quote` as a `#detachedPost` naming the public URI (the quoted
    /// author detached it), left out of `listInteractions` on the public
    /// subject, and giving no `quote` notification. The quoting post itself
    /// still shows, and its own `viewer.embeddingDisabled` keeps meaning its
    /// own postgate.
    pub fn detaches(self) -> bool {
        self != PublicPostgate::None
    }
}

/// Whether a hidden quote of a public post is listed to `caller` by
/// `tools.umbrae.space.listInteractions` on that public subject: the caller
/// may see the quoting post in its space now (so quotes from spaces it
/// isn't served are never listed), and the public postgate doesn't detach
/// it.
pub fn public_quote_listed(
    caller: &str,
    quote: &SpaceRecordUri,
    state: &SpaceState,
    ctx: &impl ViewContext,
    postgate: PublicPostgate,
) -> bool {
    !postgate.detaches() && can_view_record(Some(caller), quote, state, ctx)
}

/// The kinds of space `tools.umbrae.space.*` serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ServedKind {
    Group,
    Followers,
    OnlyMe,
    Everyone,
}

impl ServedKind {
    /// A `tools.umbrae.space` space this family may serve, by its key;
    /// `None` for the profile and block spaces, community spaces and every
    /// other space type.
    pub fn of(space: &SpaceRef) -> Option<Self> {
        if space.space_type() != SPACE_TYPE {
            return None;
        }
        let k = space.skey();
        if is_valid_tid(k) {
            Some(ServedKind::Group)
        } else if k == FOLLOWERS_SKEY {
            Some(ServedKind::Followers)
        } else if is_only_me(space) {
            Some(ServedKind::OnlyMe)
        } else if k == EVERYONE_SKEY {
            Some(ServedKind::Everyone)
        } else {
            None
        }
    }

    /// `#spaceView.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            ServedKind::Group => "group",
            ServedKind::Followers => "followers",
            ServedKind::OnlyMe => "onlyMe",
            ServedKind::Everyone => "everyone",
        }
    }
}

/// Whether an app's copy of a space is fresh: it holds an unexpired
/// credential for it, and its last sync with it succeeded. A copy that
/// isn't fresh is served to nobody. A failed sync alone doesn't make the
/// space wanted, since a new token doesn't cure a host outage.
pub fn is_fresh(credential_expires_at: Option<i64>, last_sync_ok: bool, now: i64) -> bool {
    last_sync_ok && credential_expires_at.is_some_and(|exp| exp > now)
}

/// Whether this app serves `caller` the space `state` describes through
/// `tools.umbrae.space.*`. `fresh` is [`is_fresh`] for its copy;
/// `managing_here` says the app is the `managingApp` of the space's
/// published policy. For an everyone space, `state.members` is that app's
/// own admission table, with `read` for the accounts it admits for read.
/// - **a group or followers space:** a fresh copy, whose policy passes
///   `check_policy`, to its authority and the current members with `read`
///   in the copy's published member list ([`can_view_space`]);
/// - **only-me:** a fresh copy, to its authority alone;
/// - **an everyone space:** only at its managing app, from a fresh copy,
///   to its authority and the accounts admitted for read now (a labeler
///   admitted for write alone gets nothing);
/// - **anything else** (the profile and block spaces, community spaces,
///   other space types): never.
///
/// A space not served answers exactly as a missing one does. A moderator
/// gets the answer its membership gives.
pub fn serves_space(
    caller: &str,
    state: &SpaceState,
    fresh: bool,
    managing_here: bool,
    ctx: &impl ViewContext,
) -> bool {
    let Some(kind) = ServedKind::of(&state.space) else {
        return false;
    };
    if !fresh || state.deleted {
        return false;
    }
    match kind {
        ServedKind::OnlyMe => caller == state.space.authority(),
        ServedKind::Group | ServedKind::Followers => can_view_space(Some(caller), state, ctx),
        ServedKind::Everyone => managing_here && can_view_space(Some(caller), state, ctx),
    }
}

/// The most `getUnreadCount` answers: a count of this many means this many
/// or more.
pub const UNREAD_CAP: usize = 1000;

/// What `getUnreadCount` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadCount {
    pub count: usize,
    /// The app stopped before examining every candidate (at
    /// [`UNREAD_CAP`], or at its own work bound): the count is a lower
    /// bound, which clients show as "N+".
    pub lower_bound: bool,
}

/// Count unread notifications over `candidates`, newest first: each is
/// `None` where the live check hides it from the caller now, or whether
/// it's unread. Counting stops at [`UNREAD_CAP`] unread items, or after
/// examining `work_bound` candidates (at least [`UNREAD_CAP`]), so a flood
/// of candidates that fail the live check (a removed member's old
/// community, spam mentions in a space the caller can't read) never makes
/// the count scan without bound.
pub fn count_unread(
    candidates: impl IntoIterator<Item = Option<bool>>,
    work_bound: usize,
) -> UnreadCount {
    let bound = work_bound.max(UNREAD_CAP);
    let mut it = candidates.into_iter();
    let mut count = 0;
    let mut examined = 0;
    while count < UNREAD_CAP && examined < bound {
        let Some(c) = it.next() else {
            return UnreadCount {
                count,
                lower_bound: false,
            };
        };
        examined += 1;
        if c == Some(true) {
            count += 1;
        }
    }
    // Stopped at the cap or the bound: a lower bound if anything is left.
    let more = it.next().is_some();
    UnreadCount {
        count,
        lower_bound: more,
    }
}

/// An embed that keeps its media when its record goes.
const RECORD_WITH_MEDIA: &str = "app.bsky.embed.recordWithMedia";
/// Top-level fields whose reference a record can't do without: when it
/// goes, the record is left out.
const REQUIRED_REFS: [&str; 3] = ["subject", "list", "post"];

/// A record's value as a view serves it: the stored value with every
/// `at:space` reference the viewer can't follow removed. `visible` says
/// whether the viewer may see a record now; it's asked about every space
/// record URI in the value, at any depth, as a whole string or a strong ref,
/// whether or not the view resolves it. A string in the space-URI family
/// that isn't a strict `at:space` record URI (the legacy form included)
/// can't be followed. Public `at://` references and DIDs stay, as does text
/// that merely mentions a URI.
///
/// Where a removal would leave something required empty, the smallest
/// enclosing object goes:
/// - **`reply`** goes whole unless its root and parent are both visible
///   **and** the stored root is `derived_root` ([`derive_root`]); the view's
///   `#replyContext` says what stands there. A value with a `reply` and no
///   `derived_root` loses it (fail closed).
/// - **A record embed:** `app.bsky.embed.record` goes; `recordWithMedia`
///   becomes its `media`, a plain media embed.
/// - **`via`**, and any other optional top-level field, goes.
/// - **An array** loses the entry (each of a post's `feeds`, a starter
///   pack's `feeds`), and goes when nothing is left.
/// - **Any other object** holding the reference goes (a strong ref, a facet
///   feature): fields inside objects are treated as required, so nothing is
///   left dangling.
/// - **`subject`, `list` or `post`** at the top: the record is left out
///   (`None`), as a `listOptOut` whose list the viewer can't see.
///
/// `record.cid` stays the stored record's; clients don't check served
/// values against it.
pub fn redact_value(
    value: &Map,
    derived_root: Option<&str>,
    visible: impl Fn(&SpaceRecordUri) -> bool,
) -> Option<Map> {
    let follow = |t: &str| followable(t, &visible);
    redact_with(value, &follow, |v| keep_reply(v, derived_root, &follow))
}

/// A private-space record's value as every private read method serves it
/// (`tools.umbrae.private.*`, and the private items of
/// `tools.umbrae.notification.*`): [`redact_value`]'s rule, with each
/// reference's visibility decided by the private read surface. `space` is
/// the private space; `held` says whether it holds a record, and `visible`
/// whether the viewer may see a held one now (`private_read` shows it).
/// - **An owner's alias** (an `at://` URI under the owner's DID in one of
///   the five native collections) is mapped to its `at:space` form for the
///   visibility test only: an alias of a held record the viewer can't see
///   is removed; one of a visible record, or of nothing held, stays as the
///   stored string.
/// - **A URI naming the owner's rules or an approval,** in either form, is
///   always removed, whatever is held, so its fate tells a writer nothing.
/// - **Any other public `at://` reference** stays.
/// - **An `at:space` reference** stays when it names a held record the
///   viewer may see, or the owner's record in this space that's no longer
///   held (deleted, or moved out on going public); otherwise it goes, by the
///   smallest-enclosing-object rule.
/// - **`reply`** stays when every reference in it stays by these rules. It
///   isn't tied to a derived root, as it is in communities.
///
/// A record whose required reference goes (a like of a post the viewer
/// can't see) is `None`: left out of lists, `notFound` in `getRecords`.
pub fn redact_private_value(
    value: &Map,
    space: &SpaceRef,
    held: impl Fn(&SpaceRecordUri) -> bool,
    visible: impl Fn(&SpaceRecordUri) -> bool,
) -> Option<Map> {
    let follow = |t: &str| private_followable(t, space, &held, &visible);
    redact_with(value, &follow, |v| intact(v, &follow))
}

/// The native collections an owner's public alias may name.
const ALIASED: [&str; 5] = [
    BSKY_POST,
    BSKY_REPOST,
    BSKY_LIKE,
    BSKY_THREADGATE,
    BSKY_POSTGATE,
];

fn private_followable(
    t: &str,
    space: &SpaceRef,
    held: &impl Fn(&SpaceRecordUri) -> bool,
    visible: &impl Fn(&SpaceRecordUri) -> bool,
) -> bool {
    let owner = space.authority();
    let private_meta = |c: &str| c == PRIVATE_RULES || c == PRIVATE_APPROVAL;
    if is_space_uri(t) {
        let Ok(u) = SpaceRecordUri::parse(t) else {
            return false;
        };
        if u.space() == space && private_meta(u.collection()) {
            return false;
        }
        if held(&u) {
            return visible(&u);
        }
        // The owner's own record here, no longer held: left as stored.
        return u.space() == space && u.author() == owner;
    }
    let Some(p) = PublicUri::parse(t) else {
        return true;
    };
    if p.did != owner {
        return true;
    }
    if private_meta(&p.collection) {
        return false;
    }
    if ALIASED.contains(&p.collection.as_str()) {
        if let Ok(u) = space.record(&p.did, &p.collection, &p.rkey) {
            if held(&u) {
                return visible(&u);
            }
        }
    }
    true
}

fn redact_with(
    value: &Map,
    follow: &dyn Fn(&str) -> bool,
    keep_reply: impl Fn(&Value) -> bool,
) -> Option<Map> {
    let mut out = Map::new();
    for (k, v) in value {
        if k == "reply" {
            if keep_reply(v) {
                out.insert(k.clone(), v.clone());
            }
            continue;
        }
        match walk(v, follow) {
            Some(x) => {
                out.insert(k.clone(), x);
            }
            None if REQUIRED_REFS.contains(&k.as_str()) => return None,
            None => {}
        }
    }
    Some(out)
}

fn followable(t: &str, visible: &impl Fn(&SpaceRecordUri) -> bool) -> bool {
    !is_space_uri(t) || SpaceRecordUri::parse(t).is_ok_and(|u| visible(&u))
}

/// Whether nothing in `v` would be removed.
fn intact(v: &Value, follow: &dyn Fn(&str) -> bool) -> bool {
    match v {
        Value::Text(t) => follow(t),
        Value::Array(a) => a.iter().all(|x| intact(x, follow)),
        Value::Map(m) => m.values().all(|x| intact(x, follow)),
        _ => true,
    }
}

fn keep_reply(v: &Value, derived_root: Option<&str>, follow: &dyn Fn(&str) -> bool) -> bool {
    let Value::Map(m) = v else {
        return false;
    };
    let uri = |k: &str| match m.get(k) {
        Some(Value::Map(r)) => match r.get("uri") {
            Some(Value::Text(t)) => Some(t.as_str()),
            _ => None,
        },
        _ => None,
    };
    match (uri("root"), uri("parent")) {
        (Some(root), Some(_)) => derived_root == Some(root) && intact(v, follow),
        _ => false,
    }
}

/// `v` with its unfollowable references removed, or `None` when `v` itself
/// goes.
fn walk(v: &Value, follow: &dyn Fn(&str) -> bool) -> Option<Value> {
    match v {
        Value::Text(t) => follow(t).then(|| v.clone()),
        Value::Array(a) => {
            let kept: Vec<Value> = a.iter().filter_map(|x| walk(x, follow)).collect();
            (a.is_empty() || !kept.is_empty()).then_some(Value::Array(kept))
        }
        Value::Map(m) => {
            let mut out = Map::new();
            let mut lost = Vec::new();
            for (k, x) in m {
                match walk(x, follow) {
                    Some(y) => {
                        out.insert(k.clone(), y);
                    }
                    None => lost.push(k.as_str()),
                }
            }
            if lost.is_empty() {
                return Some(Value::Map(out));
            }
            let with_media =
                matches!(m.get("$type"), Some(Value::Text(t)) if t == RECORD_WITH_MEDIA);
            if with_media && lost == ["record"] {
                return out.remove("media");
            }
            None
        }
        _ => Some(v.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::can_view_record;
    use crate::community::{referenced_post, ReferencedPost};
    use crate::space::{community_space, managed_policy};
    use crate::{SpaceState, Tri, ViewContext};
    use umbrae_core::cid::Cid;
    use umbrae_lexicons::{CommunityRef, FEED, LIST, LIST_OPT_OUT, POST, STARTERPACK};

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const APP: &str = "did:web:app.example#umbrae_app";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn map(pairs: &[(&str, Value)]) -> Map {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect()
    }

    fn sref(uri: &str) -> Value {
        Value::Map(map(&[
            ("uri", t(uri)),
            ("cid", t(&Cid::for_drisl(b"x").to_string())),
        ]))
    }

    fn art() -> CommunityRef {
        CommunityRef::new(APP, "art").unwrap()
    }

    fn uri(author: &str, collection: &str, rkey: &str) -> String {
        community_space(author, &art())
            .unwrap()
            .record(author, collection, rkey)
            .unwrap()
            .to_string()
    }

    /// Alice's posts are visible; Bob's are gone (he was removed).
    fn visible(u: &SpaceRecordUri) -> bool {
        u.author() == ALICE
    }

    #[test]
    fn limits_refuse_never_clamp() {
        assert_eq!(page_limit(None), Some(50));
        assert_eq!(page_limit(Some(1)), Some(1));
        assert_eq!(page_limit(Some(100)), Some(100));
        for bad in [0, -1, 101, i64::MAX] {
            assert_eq!(page_limit(Some(bad)), None, "{bad}");
        }
        let (min, max, d) = THREAD_DEPTH;
        assert_eq!(bounded(None, min, max, d), Some(6));
        assert_eq!(bounded(Some(0), min, max, d), Some(0));
        assert_eq!(bounded(Some(11), min, max, d), None);
        let (min, max, d) = THREAD_PARENT_HEIGHT;
        assert_eq!(bounded(None, min, max, d), Some(80));
        assert_eq!(bounded(Some(101), min, max, d), None);
    }

    #[test]
    fn positions_order_by_sort_at_then_uri() {
        // A future-dated post sits at its first sighting, a backdated one
        // at its createdAt.
        let seen = 1_733_100_000_000;
        let future = Position::of("2099-01-01T00:00:00Z", seen, "b");
        let back = Position::of("2020-01-01T00:00:00Z", seen, "c");
        let now = Position::of("not a date", seen, "a");
        assert_eq!(future.sort_at_ms, seen);
        assert_eq!(now.sort_at_ms, seen);
        assert!(back.sort_at_ms < seen);
        let mut list = vec![back.clone(), now.clone(), future.clone()];
        list.sort_by(|a, b| b.cmp(a));
        // Same sortAt: uri descending breaks the tie.
        assert_eq!(list, [future.clone(), now.clone(), back.clone()]);
        assert!(now.is_after(&future));
        assert!(back.is_after(&now));
        assert!(!future.is_after(&future));
        assert_eq!(future.sort_at(), "2024-12-02T00:40:00.000Z");
        assert_eq!(Position::from_bytes(&future.to_bytes()), Some(future));
        assert_eq!(Position::from_bytes(b"short"), None);
    }

    fn page(shown: &[bool], limit: usize, bound: usize) -> Page<usize, usize> {
        fill_page(
            shown.iter().enumerate().map(|(i, s)| (i, s.then_some(i))),
            limit,
            bound,
        )
    }

    #[test]
    fn pages_over_a_filtered_list() {
        // Nothing filtered: a full page has a plain cursor at its last item,
        // even when nothing follows.
        let all = [true; 5];
        let p = page(&all, 2, 10);
        assert_eq!(p.items, [0, 1]);
        assert_eq!(p.cursor, Some(NextCursor::Plain(1)));
        let p = page(&all, 5, 10);
        assert_eq!(p.cursor, Some(NextCursor::Plain(4)));
        // A short page with nothing left is the end.
        let p = page(&all, 10, 100);
        assert_eq!((p.items.len(), p.cursor), (5, None));
        // Filtered items are read past, and a plain cursor never sits on
        // one: the page fills from further down.
        let mixed = [false, true, false, false, true, true];
        let p = page(&mixed, 2, 100);
        assert_eq!(p.items, [1, 4]);
        assert_eq!(p.cursor, Some(NextCursor::Plain(4)));
        // A short page whose end is filtered items: the end, no cursor.
        let p = page(&[true, false, false], 2, 100);
        assert_eq!((p.items, p.cursor), (vec![0], None));
        // A viewer blocking the busiest writer: the app stops at its work
        // bound with a sealed cursor at the last position examined, which
        // here is a filtered item.
        let mut busy = vec![false; 30];
        busy.extend([true; 3]);
        let p = page(&busy, 2, 10);
        assert_eq!(p.items, Vec::<usize>::new());
        assert_eq!(p.cursor, Some(NextCursor::Sealed(9)));
        // Paging on from it reaches the rest, none skipped.
        let mut got = Vec::new();
        let mut from = 0;
        let mut sealed = 0;
        loop {
            let p = fill_page(
                busy.iter()
                    .enumerate()
                    .skip(from)
                    .map(|(i, s)| (i, s.then_some(i))),
                2,
                10,
            );
            got.extend(p.items);
            match p.cursor {
                Some(NextCursor::Sealed(c)) => {
                    sealed += 1;
                    from = c + 1;
                }
                Some(NextCursor::Plain(c)) => from = c + 1,
                None => break,
            }
        }
        assert_eq!(got, [30, 31, 32]);
        assert_eq!(sealed, 3);
        // Stopped at the bound with nothing left: the end, not a cursor.
        let p = page(&[false; 10], 2, 10);
        assert_eq!(p.cursor, None);
        // The bound is never below the limit.
        let p = page(&all, 5, 1);
        assert_eq!(p.cursor, Some(NextCursor::Plain(4)));
    }

    #[test]
    fn cursors_on_the_wire() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let m = umbrae_lexicons::COMMUNITY_GET_TIMELINE;
        let pos = Position::of(
            "2025-01-26T10:00:00Z",
            i64::MAX,
            &uri(ALICE, POST, "3mbaaaaaaaaa2"),
        );
        let plain = cursor_string(secret, ALICE, m, &NextCursor::Plain(pos.clone())).unwrap();
        assert_eq!(open_cursor(secret, BOB, m, &plain), Some(pos.clone()));
        let sealed = cursor_string(secret, ALICE, m, &NextCursor::Sealed(pos.clone())).unwrap();
        assert!(!sealed.contains("did:plc"));
        assert_eq!(open_cursor(secret, ALICE, m, &sealed), Some(pos.clone()));
        // Another caller, or another method: InvalidRequest.
        assert_eq!(open_cursor(secret, BOB, m, &sealed), None);
        assert_eq!(
            open_cursor(
                secret,
                ALICE,
                umbrae_lexicons::COMMUNITY_GET_FEED_POSTS,
                &sealed
            ),
            None
        );
        assert_eq!(open_cursor(secret, ALICE, m, "garbage"), None);
    }

    #[test]
    fn roots_are_derived_along_the_chain() {
        // A top-level post is its own root.
        assert_eq!(derive_root("a", None, None), "a");
        // A held chain: the parent's derived root, whatever the reply names.
        assert_eq!(derive_root("c", Some("false-root"), Some("a")), "a");
        assert_eq!(derive_root("c", Some("a"), Some("a")), "a");
        // A broken chain (a parent the app never saw): the claim counts.
        assert_eq!(derive_root("c", Some("x"), None), "x");
        // A reply to a since-deleted post: the app kept its derived root,
        // so a reply naming an ungated root is still under the real one.
        let deleted_parent_root = derive_root("b", Some("a"), Some("a"));
        assert_eq!(
            derive_root("c", Some("ungated"), Some(deleted_parent_root.as_str())),
            "a"
        );
        // And a reply to that reply.
        assert_eq!(derive_root("d", Some("ungated"), Some("a")), "a");
    }

    #[test]
    fn replies_are_disabled_for_readers_gates_and_blocks() {
        assert!(!reply_disabled(Some(Role::Writer), false, false));
        assert!(reply_disabled(Some(Role::Reader), false, false));
        assert!(reply_disabled(None, false, false));
        assert!(reply_disabled(Some(Role::Writer), true, false));
        assert!(reply_disabled(Some(Role::Writer), false, true));
    }

    fn reply(root: &str, parent: &str) -> Value {
        Value::Map(map(&[("root", sref(root)), ("parent", sref(parent))]))
    }

    fn post(extra: &[(&str, Value)]) -> Map {
        let mut m = map(&[
            ("$type", t(POST)),
            ("text", t("hi")),
            ("createdAt", t("2025-01-26T10:00:00Z")),
        ]);
        m.extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
        m
    }

    #[test]
    fn a_reply_goes_with_an_unseen_root_or_parent_or_a_false_root() {
        let (a1, a2, b1) = (
            uri(ALICE, POST, "3mbaaaaaaaaa2"),
            uri(ALICE, POST, "3mbaaaaaaaaa3"),
            uri(BOB, POST, "3mbaaaaaaaaa4"),
        );
        // Both visible, and the stored root is the derived one: kept.
        let ok = post(&[("reply", reply(&a1, &a2))]);
        assert_eq!(
            redact_value(&ok, Some(a1.as_str()), visible),
            Some(ok.clone())
        );
        // An unavailable parent, or root: reply goes, the post stays.
        for v in [reply(&a1, &b1), reply(&b1, &a2)] {
            let r = redact_value(&post(&[("reply", v)]), Some(a1.as_str()), visible).unwrap();
            assert!(!r.contains_key("reply"));
            assert_eq!(r.get("text"), Some(&t("hi")));
        }
        // The stored root differs from the derived one: reply goes.
        let r = redact_value(&ok, Some(a2.as_str()), visible).unwrap();
        assert!(!r.contains_key("reply"));
        // No derived root given: fail closed.
        assert!(!redact_value(&ok, None, visible)
            .unwrap()
            .contains_key("reply"));
    }

    #[test]
    fn embeds_feeds_and_via() {
        let (a1, b1) = (
            uri(ALICE, POST, "3mbaaaaaaaaa2"),
            uri(BOB, POST, "3mbaaaaaaaaa4"),
        );
        let record_embed = |u: &str| {
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.record")),
                ("record", sref(u)),
            ]))
        };
        // A quote of an unavailable post: the embed goes.
        let q = post(&[("embed", record_embed(&b1))]);
        assert!(!redact_value(&q, None, visible)
            .unwrap()
            .contains_key("embed"));
        let q = post(&[("embed", record_embed(&a1))]);
        assert_eq!(redact_value(&q, None, visible), Some(q.clone()));
        // recordWithMedia keeps its media as a plain media embed.
        let media = Value::Map(map(&[
            ("$type", t("app.bsky.embed.images")),
            ("images", Value::Array(vec![])),
        ]));
        let rwm = |u: &str| {
            Value::Map(map(&[
                ("$type", t(RECORD_WITH_MEDIA)),
                ("record", Value::Map(map(&[("record", sref(u))]))),
                ("media", media.clone()),
            ]))
        };
        let r = redact_value(&post(&[("embed", rwm(&b1))]), None, visible).unwrap();
        assert_eq!(r.get("embed"), Some(&media));
        let kept = post(&[("embed", rwm(&a1))]);
        assert_eq!(redact_value(&kept, None, visible), Some(kept.clone()));
        // feeds: a removed creator's feed leaves; an empty array goes.
        let (fa, fb) = (
            uri(ALICE, FEED, "3mbaaaaaaaab2"),
            uri(BOB, FEED, "3mbaaaaaaaab3"),
        );
        let p = post(&[("feeds", Value::Array(vec![sref(&fa), sref(&fb)]))]);
        let r = redact_value(&p, None, visible).unwrap();
        assert_eq!(r.get("feeds"), Some(&Value::Array(vec![sref(&fa)])));
        let p = post(&[("feeds", Value::Array(vec![sref(&fb)]))]);
        assert!(!redact_value(&p, None, visible)
            .unwrap()
            .contains_key("feeds"));
        // via on a like: goes, the like stays.
        let like = map(&[
            ("$type", t(umbrae_lexicons::LIKE)),
            ("subject", sref(&a1)),
            (
                "via",
                sref(&uri(BOB, umbrae_lexicons::REPOST, "3mbaaaaaaaab4")),
            ),
            ("createdAt", t("2025-01-26T10:00:00Z")),
        ]);
        let r = redact_value(&like, None, visible).unwrap();
        assert!(!r.contains_key("via"));
        assert!(r.contains_key("subject"));
        // A like of an unavailable post isn't served at all.
        let mut gone = like.clone();
        gone.insert("subject".into(), sref(&b1));
        assert_eq!(redact_value(&gone, None, visible), None);
        // Text that mentions a hidden URI isn't a reference; a link facet
        // naming one is, and the facet goes.
        let facet = |u: &str| {
            Value::Map(map(&[
                (
                    "index",
                    Value::Map(map(&[
                        ("byteStart", Value::Integer(0)),
                        ("byteEnd", Value::Integer(2)),
                    ])),
                ),
                (
                    "features",
                    Value::Array(vec![Value::Map(map(&[
                        ("$type", t("app.bsky.richtext.facet#link")),
                        ("uri", t(u)),
                    ]))]),
                ),
            ]))
        };
        let p = post(&[
            ("text", t(&format!("see {b1}"))),
            (
                "facets",
                Value::Array(vec![facet(&b1), facet("https://example.com")]),
            ),
        ]);
        let r = redact_value(&p, None, visible).unwrap();
        assert_eq!(r.get("text"), Some(&t(&format!("see {b1}"))));
        assert_eq!(
            r.get("facets"),
            Some(&Value::Array(vec![facet("https://example.com")]))
        );
        // The legacy form can't be followed, even to a visible record.
        let rest = a1.strip_prefix(&format!("at:space/{ALICE}/")).unwrap();
        let legacy = format!("at://{ALICE}/space/{rest}");
        assert!(SpaceRecordUri::parse_legacy(&legacy).is_ok_and(|u| visible(&u)));
        let p = post(&[("embed", record_embed(&legacy))]);
        assert!(!redact_value(&p, None, visible)
            .unwrap()
            .contains_key("embed"));
    }

    #[test]
    fn records_whose_required_reference_goes_are_left_out() {
        let (lb, la) = (
            uri(BOB, LIST, "3mbaaaaaaaab5"),
            uri(ALICE, LIST, "3mbaaaaaaaab6"),
        );
        let opt_out = |l: &str| {
            map(&[
                ("$type", t(LIST_OPT_OUT)),
                ("subject", sref(l)),
                ("createdAt", t("2025-01-26T10:00:00Z")),
            ])
        };
        assert_eq!(redact_value(&opt_out(&lb), None, visible), None);
        assert_eq!(
            redact_value(&opt_out(&la), None, visible),
            Some(opt_out(&la))
        );
        // A starter pack's feeds: each unseen one leaves.
        let (ga, gb) = (
            uri(ALICE, umbrae_lexicons::FEED_GENERATOR, "3mbaaaaaaaab7"),
            uri(BOB, umbrae_lexicons::FEED_GENERATOR, "3mbaaaaaaaab8"),
        );
        let pack = map(&[
            ("$type", t(STARTERPACK)),
            ("name", t("p")),
            ("list", t("3mbaaaaaaaab6")),
            ("feeds", Value::Array(vec![sref(&gb), sref(&ga)])),
            ("createdAt", t("2025-01-26T10:00:00Z")),
        ]);
        let r = redact_value(&pack, None, visible).unwrap();
        assert_eq!(r.get("feeds"), Some(&Value::Array(vec![sref(&ga)])));
        assert_eq!(r.get("list"), Some(&t("3mbaaaaaaaab6")));
    }

    #[test]
    fn an_embedded_posts_value_is_redacted_too() {
        // The view redacts each value it serves, at any depth: the quoted
        // post's own reply to a removed writer's post goes from its value.
        let (a1, a2, b1) = (
            uri(ALICE, POST, "3mbaaaaaaaaa2"),
            uri(ALICE, POST, "3mbaaaaaaaaa3"),
            uri(BOB, POST, "3mbaaaaaaaaa4"),
        );
        let embedded = post(&[("reply", reply(&b1, &b1))]);
        let r = redact_value(&embedded, Some(b1.as_str()), visible).unwrap();
        assert!(!r.contains_key("reply"));
        let quoting = post(&[(
            "embed",
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.record")),
                ("record", sref(&a2)),
            ])),
        )]);
        assert_eq!(
            redact_value(&quoting, Some(a1.as_str()), visible),
            Some(quoting.clone())
        );
    }

    struct Blocks(Vec<(&'static str, &'static str)>);
    impl ViewContext for Blocks {
        fn is_active(&self, _: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, a: &str, b: &str) -> Tri {
            if self
                .0
                .iter()
                .any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a))
            {
                Tri::Yes
            } else {
                Tri::No
            }
        }
    }

    #[test]
    fn a_block_filters_only_for_its_two_parties() {
        // Bob blocks Carol. Carol gets the notice for Bob's post and can't
        // reply under it; Alice, a third party, sees the post.
        let mut bobs = SpaceState::new(
            community_space(BOB, &art()).unwrap(),
            Some(managed_policy(APP)),
        );
        bobs.community = Some(art());
        for m in [ALICE, BOB, CAROL] {
            bobs.members.insert(
                m,
                umbrae_core::policy::MemberAccess {
                    read: true,
                    write: true,
                },
            );
        }
        let b1 = bobs.space.record(BOB, POST, "3mbaaaaaaaaa4").unwrap();
        let ctx = Blocks(vec![(BOB, CAROL)]);
        assert_eq!(
            referenced_post(Some(CAROL), &b1, Some(&bobs), &ctx),
            ReferencedPost::Blocked
        );
        assert_eq!(
            referenced_post(Some(ALICE), &b1, Some(&bobs), &ctx),
            ReferencedPost::Visible
        );
        assert!(can_view_record(Some(ALICE), &b1, &bobs, &ctx));
        let carol_above =
            referenced_post(Some(CAROL), &b1, Some(&bobs), &ctx) == ReferencedPost::Blocked;
        assert!(reply_disabled(Some(Role::Writer), false, carol_above));
        // In Carol's served values, Bob's post isn't followable; in Alice's
        // it is.
        let quoting = post(&[(
            "embed",
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.record")),
                ("record", sref(&b1.to_string())),
            ])),
        )]);
        let (bs, cx) = (&bobs, &ctx);
        let for_viewer =
            |v: &'static str| move |u: &SpaceRecordUri| can_view_record(Some(v), u, bs, cx);
        assert!(!redact_value(&quoting, None, for_viewer(CAROL))
            .unwrap()
            .contains_key("embed"));
        assert!(redact_value(&quoting, None, for_viewer(ALICE))
            .unwrap()
            .contains_key("embed"));
    }

    mod part2 {
        use super::*;
        use crate::access::Members;
        use crate::handoff::{wanted, Held};
        use crate::space::{
            everyone_space, group_policy, group_space, only_me_space, private_space,
        };
        use umbrae_core::policy::MemberAccess;
        use umbrae_lexicons::{
            validate_record, Record, RULE_FOLLOWER, RULE_FOLLOWING, RULE_LIST, RULE_MENTION,
            THREADGATE,
        };

        const DAN: &str = "did:plc:danddddddddddddddddddddd";
        const G1: &str = "3mbbbbbbbbbb2";
        const G2: &str = "3mbbbbbbbbbb3";
        const PUBLIC: &str =
            "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";

        struct Open;
        impl ViewContext for Open {
            fn is_active(&self, _: &str) -> Tri {
                Tri::Yes
            }
            fn blocked(&self, _: &str, _: &str) -> Tri {
                Tri::No
            }
        }

        fn rw() -> MemberAccess {
            MemberAccess {
                read: true,
                write: true,
            }
        }

        /// A group of Alice's with these members.
        fn group(key: &str, members: &[(&str, MemberAccess)]) -> SpaceState {
            let mut s = SpaceState::new(group_space(ALICE, key).unwrap(), Some(group_policy(None)));
            let mut m = Members::default();
            for (d, a) in members {
                m.insert(d, *a);
            }
            s.members = m;
            s
        }

        fn rule_value(ty: &str) -> Value {
            if ty == RULE_LIST {
                Value::Map(map(&[("$type", t(ty)), ("list", t("3mbaaaaaaaab6"))]))
            } else {
                Value::Map(map(&[("$type", t(ty))]))
            }
        }

        /// A validated threadgate on Alice's post at 3mbaaaaaaaaa2 in
        /// `space`, with these rule types (unknown ones included).
        fn gate(space: &SpaceRef, rules: &[&str]) -> Threadgate {
            let at = space.record(ALICE, THREADGATE, "3mbaaaaaaaaa2").unwrap();
            let post_uri = space.record(ALICE, POST, "3mbaaaaaaaaa2").unwrap();
            let v = map(&[
                ("$type", t(THREADGATE)),
                ("post", t(&post_uri.to_string())),
                (
                    "allow",
                    Value::Array(rules.iter().map(|r| rule_value(r)).collect()),
                ),
                ("createdAt", t("2025-01-26T10:00:00Z")),
            ]);
            match validate_record(&at, &v) {
                Ok(Some(Record::Threadgate(g))) => *g,
                other => panic!("{other:?}"),
            }
        }

        #[test]
        fn reply_kinds_by_space_type() {
            let g = group_space(ALICE, G1).unwrap();
            let c = community_space(ALICE, &art()).unwrap();
            let all = [
                RULE_FOLLOWER,
                RULE_MENTION,
                RULE_LIST,
                RULE_FOLLOWER,
                RULE_FOLLOWING,
            ];
            // Order of first appearance, deduplicated.
            assert_eq!(
                effective_reply_kinds(&g, &gate(&g, &all)),
                Some(vec![
                    ReplyKind::Follower,
                    ReplyKind::Mention,
                    ReplyKind::List,
                    ReplyKind::Following
                ])
            );
            // A community drops follower and list: those alone give [].
            assert_eq!(
                effective_reply_kinds(&c, &gate(&c, &[RULE_FOLLOWER, RULE_LIST])),
                Some(vec![])
            );
            assert_eq!(
                effective_reply_kinds(&c, &gate(&c, &all)),
                Some(vec![ReplyKind::Mention, ReplyKind::Following])
            );
            // An unknown rule type is dropped at validation: it admits nobody.
            let other = "tools.umbrae.threadgate#someFutureRule";
            assert_eq!(
                effective_reply_kinds(&g, &gate(&g, &[other, RULE_MENTION])),
                Some(vec![ReplyKind::Mention])
            );
            // No allow: no replyGate.
            let mut open = gate(&g, &[]);
            open.allow = None;
            assert_eq!(effective_reply_kinds(&g, &open), None);
            assert_eq!(
                [
                    ReplyKind::Mention,
                    ReplyKind::Following,
                    ReplyKind::Follower,
                    ReplyKind::List
                ]
                .map(ReplyKind::as_str),
                ["mention", "following", "follower", "list"]
            );
        }

        #[test]
        fn the_roots_author_is_always_admitted_and_unknown_rules_admit_nobody() {
            let g = group_space(ALICE, G1).unwrap();
            let root = g.record(ALICE, POST, "3mbaaaaaaaaa2").unwrap();
            // allow: [] admits only the author.
            let empty = gate(&g, &[]);
            assert!(gate_admits(ALICE, &root, Some(&empty), |_| true));
            assert!(!gate_admits(BOB, &root, Some(&empty), |_| true));
            // One unknown rule beside mention: only a mentioned account (and
            // the author) gets in; the unknown rule lets nobody through.
            let other = "tools.umbrae.threadgate#someFutureRule";
            let g2 = gate(&g, &[other, RULE_MENTION]);
            let mentioned =
                |v: &'static str| move |r: &ReplyRule| *r == ReplyRule::Mention && v == BOB;
            assert!(gate_admits(BOB, &root, Some(&g2), mentioned(BOB)));
            assert!(!gate_admits(CAROL, &root, Some(&g2), mentioned(CAROL)));
            assert!(gate_admits(ALICE, &root, Some(&g2), |_| false));
            // Only unknown rules: like an empty allow.
            let g3 = gate(&g, &[other]);
            assert!(!gate_admits(BOB, &root, Some(&g3), |_| true));
            // No gate: anyone.
            assert!(gate_admits(CAROL, &root, None, |_| false));
            // In a community, follower and list admit nobody, whatever the
            // app's evaluation would say; the bit follows.
            let c = community_space(ALICE, &art()).unwrap();
            let croot = c.record(ALICE, POST, "3mbaaaaaaaaa2").unwrap();
            let cg = gate(&c, &[RULE_FOLLOWER]);
            assert!(!gate_admits(BOB, &croot, Some(&cg), |_| true));
            assert!(reply_disabled(
                Some(Role::Writer),
                !gate_admits(BOB, &croot, Some(&cg), |_| true),
                false
            ));
            assert!(!reply_disabled(
                Some(Role::Writer),
                !gate_admits(ALICE, &croot, Some(&cg), |_| true),
                false
            ));
        }

        #[test]
        fn which_spaces_an_app_serves_to_whom() {
            let reader_only = MemberAccess {
                read: true,
                write: false,
            };
            let write_only = MemberAccess {
                read: false,
                write: true,
            };
            let g = group(G1, &[(BOB, rw()), (DAN, reader_only)]);
            // Members and the authority, from a fresh copy; not Carol.
            for who in [ALICE, BOB, DAN] {
                assert!(serves_space(who, &g, true, false, &Open), "{who}");
            }
            assert!(!serves_space(CAROL, &g, true, false, &Open));
            // Not fresh: nobody, the authority included.
            for who in [ALICE, BOB] {
                assert!(!serves_space(who, &g, false, false, &Open), "{who}");
            }
            // Only-me: its authority alone.
            let me = SpaceState::new(
                only_me_space(ALICE).unwrap(),
                Some(crate::space::only_me_policy()),
            );
            assert!(serves_space(ALICE, &me, true, false, &Open));
            assert!(!serves_space(BOB, &me, true, false, &Open));
            // Everyone: only at its managing app, to accounts admitted for
            // read; a labeler admitted for write alone gets nothing.
            let mut ev = SpaceState::new(everyone_space(ALICE).unwrap(), Some(managed_policy(APP)));
            let mut m = Members::default();
            m.insert(BOB, rw());
            m.insert(DAN, write_only);
            ev.members = m;
            assert!(serves_space(BOB, &ev, true, true, &Open));
            assert!(!serves_space(BOB, &ev, true, false, &Open));
            assert!(!serves_space(DAN, &ev, true, true, &Open));
            assert!(!serves_space(CAROL, &ev, true, true, &Open));
            // Never a community space, the profile or block space, or another
            // space type.
            let c = SpaceState::new(
                community_space(BOB, &art()).unwrap(),
                Some(managed_policy(APP)),
            );
            assert!(!serves_space(BOB, &c, true, true, &Open));
            for k in ["profile", "blocks"] {
                let s = SpaceState::new(
                    SpaceRef::new(ALICE, SPACE_TYPE, k).unwrap(),
                    Some(group_policy(None)),
                );
                assert!(!serves_space(ALICE, &s, true, true, &Open), "{k}");
            }
            let p = SpaceState::new(private_space(ALICE).unwrap(), Some(managed_policy(APP)));
            assert!(!serves_space(ALICE, &p, true, true, &Open));
            assert_eq!(
                ServedKind::of(&g.space).map(ServedKind::as_str),
                Some("group")
            );
            assert_eq!(
                ServedKind::of(&me.space).map(ServedKind::as_str),
                Some("onlyMe")
            );
        }

        #[test]
        fn a_failed_sync_unserves_the_copy_without_making_it_wanted() {
            let now = 1_733_100_000;
            let g = group(G1, &[(BOB, rw())]);
            // An unexpired credential, but the last sync failed: not fresh,
            // so Bob, a member, gets SpaceNotFound.
            let fresh = is_fresh(Some(now + 1800), false, now);
            assert!(!fresh);
            assert!(!serves_space(BOB, &g, fresh, false, &Open));
            // And the space isn't wanted: a new token doesn't cure a host
            // outage, and the credential isn't due.
            let held = |exp: i64| Held {
                space: &g.space,
                caller_may_delegate: true,
                caller_may_read: true,
                credential_expires_at: Some(exp),
                in_flight: false,
            };
            assert!(wanted([held(now + 1800)], now, 300).is_empty());
            // A lapsed credential: unserved, and wanted.
            assert!(!is_fresh(Some(now - 1), true, now));
            assert_eq!(wanted([held(now - 1)], now, 300), [g.space.to_string()]);
            // Unexpired and synced: fresh.
            assert!(is_fresh(Some(now + 1), true, now));
            assert!(!is_fresh(None, true, now));
        }

        #[test]
        fn public_quotes_list_only_from_spaces_the_caller_reads() {
            // Dan is in G1 only. Hidden quotes of Carol's public post sit in
            // G1 (Bob's) and G2 (Bob's again): Dan's listInteractions on the
            // public post lists G1's and never G2's.
            let g1 = group(G1, &[(BOB, rw()), (DAN, rw())]);
            let g2 = group(G2, &[(BOB, rw())]);
            let q1 = g1.space.record(BOB, POST, "3mbaaaaaaaaa6").unwrap();
            let q2 = g2.space.record(BOB, POST, "3mbaaaaaaaaa7").unwrap();
            for q in [&q1, &q2] {
                let v = post(&[(
                    "embed",
                    Value::Map(map(&[
                        ("$type", t("app.bsky.embed.record")),
                        ("record", sref(PUBLIC)),
                    ])),
                )]);
                assert!(validate_record(q, &v).is_ok());
            }
            let listed: Vec<&SpaceRecordUri> = [(&q1, &g1), (&q2, &g2)]
                .into_iter()
                .filter(|(q, s)| public_quote_listed(DAN, q, s, &Open, PublicPostgate::None))
                .map(|(q, _)| q)
                .collect();
            assert_eq!(listed, [&q1]);
            // A postgate that disables quoting, or one not known yet, leaves
            // the quote out and detaches it.
            for pg in [PublicPostgate::Disabled, PublicPostgate::Unknown] {
                assert!(pg.detaches());
                assert!(!public_quote_listed(DAN, &q1, &g1, &Open, pg));
            }
            assert!(!PublicPostgate::None.detaches());
        }

        #[test]
        fn the_unread_count_is_bounded_by_work_not_only_by_results() {
            use std::cell::Cell;
            // A flood of candidates that fail the live check: the count stops
            // at the work bound and says it's a lower bound.
            let pulled = Cell::new(0usize);
            let flood = std::iter::repeat_with(|| {
                pulled.set(pulled.get() + 1);
                None
            })
            .take(1_000_000);
            let c = count_unread(flood, 2000);
            assert_eq!(
                c,
                UnreadCount {
                    count: 0,
                    lower_bound: true
                }
            );
            assert!(pulled.get() <= 2001, "{}", pulled.get());
            // The bound is never below the cap.
            let c = count_unread(std::iter::repeat_n(Some(true), 1500), 10);
            assert_eq!(
                c,
                UnreadCount {
                    count: UNREAD_CAP,
                    lower_bound: true
                }
            );
            // Everything examined: exact.
            let mixed = [Some(true), None, Some(false), Some(true)];
            assert_eq!(
                count_unread(mixed, 2000),
                UnreadCount {
                    count: 2,
                    lower_bound: false
                }
            );
            let exact = std::iter::repeat_n(Some(true), UNREAD_CAP);
            assert_eq!(
                count_unread(exact, 2000),
                UnreadCount {
                    count: UNREAD_CAP,
                    lower_bound: false
                }
            );
        }

        // ---- the private surface's redaction

        fn pspace() -> SpaceRef {
            private_space(ALICE).unwrap()
        }

        fn at_p(author: &str, coll: &str, rkey: &str) -> String {
            pspace().record(author, coll, rkey).unwrap().to_string()
        }

        fn alias(coll: &str, rkey: &str) -> String {
            format!("at://{ALICE}/{coll}/{rkey}")
        }

        fn bpost(extra: &[(&str, Value)]) -> Map {
            let mut m = map(&[
                ("$type", t(BSKY_POST)),
                ("text", t("hi")),
                ("createdAt", t("2025-01-26T10:00:00Z")),
            ]);
            m.extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
            m
        }

        fn embed(u: &str) -> Value {
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.record")),
                ("record", sref(u)),
            ]))
        }

        /// Held in Alice's private space: her o1 (visible), o2 (taken
        /// down: held, not visible), and Bob's b1 (visible).
        fn held(u: &SpaceRecordUri) -> bool {
            u.space() == &pspace()
                && ["3mbpaaaaaaa21", "3mbpaaaaaaa22", "3mbpaaaaaaa23"].contains(&u.rkey())
        }

        fn shown(u: &SpaceRecordUri) -> bool {
            held(u) && u.rkey() != "3mbpaaaaaaa22"
        }

        fn redact(v: &Map) -> Option<Map> {
            redact_private_value(v, &pspace(), held, shown)
        }

        #[test]
        fn private_redaction() {
            let o1 = at_p(ALICE, BSKY_POST, "3mbpaaaaaaa21");
            let o2 = at_p(ALICE, BSKY_POST, "3mbpaaaaaaa22");
            let gone = at_p(ALICE, BSKY_POST, "3mbpaaaaaaa29");
            let bobs_gone = at_p(BOB, BSKY_POST, "3mbpaaaaaaa28");
            // A child of an unavailable parent carries no reply.
            let r = redact(&bpost(&[("reply", reply(&o1, &o2))])).unwrap();
            assert!(!r.contains_key("reply"));
            // A reply to visible posts keeps it, with no derived root.
            let ok = bpost(&[("reply", reply(&o1, &o1))]);
            assert_eq!(redact(&ok), Some(ok.clone()));
            // The owner's moved reply keeps its public refs.
            let moved = bpost(&[("reply", reply(PUBLIC, PUBLIC))]);
            assert_eq!(redact(&moved), Some(moved.clone()));
            // Going public: an owner's at:space reference to a post no longer
            // held stays as stored, so Bob's in-boundary reply keeps it.
            let after = bpost(&[("reply", reply(&gone, &gone))]);
            assert_eq!(redact(&after), Some(after.clone()));
            // Another account's at:space post that isn't held goes.
            let r = redact(&bpost(&[("embed", embed(&bobs_gone))])).unwrap();
            assert!(!r.contains_key("embed"));
            // A like of a post the viewer can't see is left out.
            let like = map(&[
                ("$type", t(BSKY_LIKE)),
                ("subject", sref(&o2)),
                ("createdAt", t("2025-01-26T10:00:00Z")),
            ]);
            assert_eq!(redact(&like), None);
            // A quote of an unavailable in-space post loses its embed.
            let r = redact(&bpost(&[("embed", embed(&o2))])).unwrap();
            assert!(!r.contains_key("embed"));
            // Aliases: of a held post the viewer can't see, removed; of a
            // visible one, served as the stored string; of nothing held,
            // left as stored.
            let a2 = alias(BSKY_POST, "3mbpaaaaaaa22");
            let r = redact(&bpost(&[("embed", embed(&a2))])).unwrap();
            assert!(!r.contains_key("embed"));
            for keep in [
                alias(BSKY_POST, "3mbpaaaaaaa21"),
                alias(BSKY_POST, "3mbpaaaaaaa27"),
            ] {
                let v = bpost(&[("embed", embed(&keep))]);
                assert_eq!(redact(&v), Some(v.clone()), "{keep}");
            }
            let r = redact(&bpost(&[("reply", reply(&o1, &a2))])).unwrap();
            assert!(!r.contains_key("reply"));
            // The owner's rules or an approval, in either form, held or not:
            // always removed.
            for u in [
                alias(PRIVATE_RULES, "self"),
                at_p(ALICE, PRIVATE_RULES, "self"),
                at_p(ALICE, PRIVATE_APPROVAL, "3mbpaaaaaaa26"),
                alias(PRIVATE_APPROVAL, "3mbpaaaaaaa26"),
            ] {
                let r = redact(&bpost(&[("embed", embed(&u))])).unwrap();
                assert!(!r.contains_key("embed"), "{u}");
            }
            // Other public references stay.
            let v = bpost(&[("embed", embed(PUBLIC))]);
            assert_eq!(redact(&v), Some(v.clone()));
        }
    }
}
