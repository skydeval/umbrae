//! Record validation for synced Umbrae records.
//!
//! On top of each lexicon's constraints, these rules keep hidden data
//! inside its space:
//! - a hidden reply parent or root must be in the reply's own space;
//! - a reply's parent and root are hidden, in its own space: a hidden post
//!   never replies to a public one (quote it instead);
//! - a like's or repost's subject is a hidden post in its own space; its
//!   `via`, if any, is a public record or a hidden repost in its own space;
//! - a record embed (a quote) names a public record or a hidden post in
//!   the quoting post's own space; nothing else in an embed points at a
//!   hidden record;
//! - a gallery embed (`app.bsky.embed.gallery`, on its own or as
//!   recordWithMedia's media) holds at most 20 items; each image is an
//!   `image/*` blob of at most 2 MB, with alt text and an aspect ratio;
//! - in a community space, "its own space" widens to any space of the same
//!   type and community key: each member writes in their own space, so a
//!   reply, like, repost, quote or feed names records in others' spaces;
//! - a group record is the authority's own, at rkey `self`;
//! - a bookmark is the authority's own, in the only-me space (key `self`),
//!   and its subject is a hidden post (in any Umbrae space). Show it only
//!   while its owner may still see that post;
//! - notification preferences are the authority's own, at `self` in the
//!   only-me space ([`crate::NotificationPrefs`]);
//! - an in-space label (`com.atproto.label.record`) is checked by
//!   [`crate::validate_space_label`].

use crate::community::{
    feed, feed_generator, list_subscription, Feed, FeedGenerator, ListSubscription,
    MAX_FEEDS_PER_POST,
};
use crate::list::{
    exemption, list, list_opt_out, listitem, starterpack, Exemption, List, ListItem, ListOptOut,
    Starterpack,
};
use crate::prefs::{notification_prefs, NotificationPrefs};
use crate::social::{
    block, follow, postgate, profile, status, threadgate, verification, Block, Follow, Postgate,
    Profile, Status, Threadgate, Verification,
};
use crate::space_label::{validate_space_label, SpaceLabel};
use crate::{
    is_community_skey, BLOCKS_SKEY, BOOKMARK, BSKY_BLOCK, BSKY_STATUS, BSKY_VERIFICATION,
    EVERYONE_SKEY, EXEMPTION, FEED, FEED_GENERATOR, FOLLOW, FOLLOWERS_SKEY, GROUP, GROUP_RKEY,
    LIKE, LIST, LISTITEM, LIST_OPT_OUT, LIST_SUBSCRIPTION, NOTIFICATION_PREFS, POST, POSTGATE,
    PROFILE, REPOST, SELF_RKEY, SPACE_LABEL, SPACE_TYPE, STARTERPACK, THREADGATE,
};
use std::collections::BTreeMap;
use std::fmt;
use umbrae_core::cid::Cid;
use umbrae_core::drisl::Value;
use umbrae_core::uri::{
    contains_space_uri, is_space_uri, is_valid_did, is_valid_nsid, is_valid_record_key,
    is_valid_tid, SpaceRecordUri, SpaceRef,
};
use unicode_segmentation::UnicodeSegmentation;

type Map = BTreeMap<String, Value>;

/// Why a record is dropped. Carries the rule, never the record's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid record: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

/// A public record's `at://did/collection/rkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUri {
    pub did: String,
    pub collection: String,
    pub rkey: String,
}

impl PublicUri {
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("at://")?;
        let mut parts = rest.split('/');
        let (did, collection, rkey) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some()
            || !is_valid_did(did)
            || !is_valid_nsid(collection)
            || !is_valid_record_key(rkey)
        {
            return None;
        }
        Some(Self {
            did: did.to_owned(),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        })
    }
}

impl fmt::Display for PublicUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at://{}/{}/{}", self.did, self.collection, self.rkey)
    }
}

/// What a strong ref points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Hidden(SpaceRecordUri),
    Public(PublicUri),
}

impl Target {
    pub fn parse(s: &str) -> Result<Self, Invalid> {
        if is_space_uri(s) {
            SpaceRecordUri::parse(s)
                .map(Target::Hidden)
                .map_err(|_| Invalid("malformed space record URI"))
        } else {
            PublicUri::parse(s)
                .map(Target::Public)
                .ok_or(Invalid("malformed record URI"))
        }
    }

    pub fn hidden(&self) -> Option<&SpaceRecordUri> {
        match self {
            Target::Hidden(u) => Some(u),
            Target::Public(_) => None,
        }
    }
}

/// `com.atproto.repo.strongRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrongRef {
    pub target: Target,
    pub cid: Cid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub root: StrongRef,
    pub parent: StrongRef,
}

/// The parts of a post that Umbrae's rules use. The full value stays with
/// the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Post {
    pub text: String,
    pub created_at: String,
    pub reply: Option<Reply>,
    pub langs: Vec<String>,
    pub has_embed: bool,
    /// The quoted record, for `app.bsky.embed.record` and
    /// `app.bsky.embed.recordWithMedia`. A hidden one is always a post in
    /// this post's own space, or in a community, in the same community.
    pub quote: Option<StrongRef>,
    /// Community feeds it's sent to: `tools.umbrae.feed` records in this
    /// post's community, in any member's space. At most 3.
    pub feeds: Vec<StrongRef>,
    /// Self-label values (`com.atproto.label.defs#selfLabels`), as on a
    /// public post: content warnings that apply to the hidden post as they
    /// do to a public one. At most 10.
    pub labels: Vec<String>,
    /// Additional hashtags, as on a public post. At most 8.
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Like {
    pub subject: StrongRef,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

/// A repost of a hidden post, in that post's own space, or in a community,
/// in the reposter's own space for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repost {
    pub subject: StrongRef,
    pub created_at: String,
}

/// A bookmark of a hidden post, kept in the author's only-me space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmark {
    pub subject: StrongRef,
    pub created_at: String,
}

/// New record types may be added in a compatible release.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Record {
    Post(Box<Post>),
    Like(Like),
    Group(Group),
    Bookmark(Bookmark),
    Repost(Repost),
    /// A hidden list; its audience is its space's.
    List(List),
    ListItem(ListItem),
    Exemption(Exemption),
    /// A hidden profile, listing its audiences.
    Profile(Box<Profile>),
    /// A hidden follow, in only-me.
    Follow(Follow),
    Threadgate(Box<Threadgate>),
    Postgate(Box<Postgate>),
    /// A community feed.
    Feed(Box<Feed>),
    /// A list subscription, in only-me.
    ListSubscription(ListSubscription),
    /// An in-space label (`com.atproto.label.record`). Whose count is the
    /// reader's rule.
    SpaceLabel(Box<SpaceLabel>),
    /// A hidden block (native `app.bsky.graph.block`), in the owner's block
    /// space.
    Block(Block),
    /// A hidden status (native `app.bsky.actor.status`), at `self` in the
    /// owner's profile space.
    Status(Box<Status>),
    /// A hidden verification (native `app.bsky.graph.verification`), by an
    /// audience space's authority.
    Verification(Box<Verification>),
    /// A hidden feed generator, by an audience space's authority.
    FeedGenerator(Box<FeedGenerator>),
    /// A hidden starter pack, by an audience space's authority.
    Starterpack(Box<Starterpack>),
    /// A request to be left out of a hidden reference list.
    ListOptOut(ListOptOut),
    /// The owner's notification choices, at `self` in its only-me space.
    NotificationPrefs(NotificationPrefs),
}

const GALLERY: &str = "app.bsky.embed.gallery";
const GALLERY_IMAGE: &str = "app.bsky.embed.gallery#image";
const MAX_GALLERY_ITEMS: usize = 20;
const MAX_GALLERY_IMAGE: i64 = 2_000_000;

const EMBEDS: &[&str] = &[
    "app.bsky.embed.images",
    "app.bsky.embed.video",
    GALLERY,
    "app.bsky.embed.external",
    "app.bsky.embed.record",
    "app.bsky.embed.recordWithMedia",
];

/// Validate a record synced from a space, given its full URI.
///
/// `Ok(None)` for a collection that isn't Umbrae's (the PDS's published
/// policy and member records, or another app's): the caller handles or
/// ignores it.
pub fn validate_record(uri: &SpaceRecordUri, value: &Map) -> Result<Option<Record>, Invalid> {
    let space = uri.space();
    if space.space_type() != SPACE_TYPE {
        return Err(Invalid("not a tools.umbrae.space space"));
    }
    let collection = uri.collection();
    if ![
        POST,
        LIKE,
        GROUP,
        BOOKMARK,
        REPOST,
        LIST,
        LISTITEM,
        EXEMPTION,
        PROFILE,
        FOLLOW,
        THREADGATE,
        POSTGATE,
        FEED,
        LIST_SUBSCRIPTION,
        SPACE_LABEL,
        BSKY_BLOCK,
        BSKY_STATUS,
        BSKY_VERIFICATION,
        FEED_GENERATOR,
        STARTERPACK,
        LIST_OPT_OUT,
        NOTIFICATION_PREFS,
    ]
    .contains(&collection)
    {
        return Ok(None);
    }
    // The block space holds the owner's blocks and nothing else of Umbrae's.
    if space.skey() == BLOCKS_SKEY && collection != BSKY_BLOCK {
        return Err(Invalid("the block space holds only blocks"));
    }
    if collection == SPACE_LABEL {
        return Ok(Some(Record::SpaceLabel(Box::new(validate_space_label(
            uri, value,
        )?))));
    }
    match value.get("$type") {
        Some(Value::Text(t)) if t == collection => {}
        _ => return Err(Invalid("$type must match the collection")),
    }
    Ok(Some(match collection {
        POST => {
            tid_key(uri)?;
            Record::Post(Box::new(post(value, space)?))
        }
        LIKE => {
            tid_key(uri)?;
            Record::Like(like(value, space)?)
        }
        PROFILE => Record::Profile(Box::new(profile(value, uri)?)),
        BSKY_BLOCK => Record::Block(block(value, uri)?),
        BSKY_STATUS => Record::Status(Box::new(status(value, uri)?)),
        BSKY_VERIFICATION => Record::Verification(Box::new(verification(value, uri)?)),
        FEED_GENERATOR => Record::FeedGenerator(Box::new(feed_generator(value, uri)?)),
        STARTERPACK => Record::Starterpack(Box::new(starterpack(value, uri)?)),
        LIST_OPT_OUT => Record::ListOptOut(list_opt_out(value, uri)?),
        NOTIFICATION_PREFS => Record::NotificationPrefs(notification_prefs(value, uri)?),
        FOLLOW => {
            tid_key(uri)?;
            Record::Follow(follow(value, uri)?)
        }
        THREADGATE => Record::Threadgate(Box::new(threadgate(value, uri)?)),
        POSTGATE => Record::Postgate(Box::new(postgate(value, uri)?)),
        FEED => {
            tid_key(uri)?;
            Record::Feed(Box::new(feed(value, uri)?))
        }
        LIST_SUBSCRIPTION => {
            tid_key(uri)?;
            Record::ListSubscription(list_subscription(value, uri)?)
        }
        LIST | LISTITEM => {
            // A list's audience is its space's: only-me (the owner's own),
            // a group, a community or the owner's everyone space. Entries
            // name their list by key, in the same repo and space.
            tid_key(uri)?;
            if space.skey() == SELF_RKEY && uri.author() != space.authority() {
                return Err(Invalid("only-me holds only its owner's lists"));
            }
            match collection {
                LIST => Record::List(list(value)?),
                _ => Record::ListItem(listitem(value, true)?),
            }
        }
        EXEMPTION => {
            tid_key(uri)?;
            if space.skey() != SELF_RKEY || uri.author() != space.authority() {
                return Err(Invalid(
                    "exemptions live only in their owner's only-me space",
                ));
            }
            Record::Exemption(exemption(value, space.authority())?)
        }
        REPOST => {
            tid_key(uri)?;
            Record::Repost(repost(value, space)?)
        }
        BOOKMARK => {
            tid_key(uri)?;
            if space.skey() != GROUP_RKEY || uri.author() != space.authority() {
                return Err(Invalid(
                    "a bookmark lives only in its author's only-me space",
                ));
            }
            Record::Bookmark(bookmark(value)?)
        }
        _ => {
            if uri.author() != space.authority() || uri.rkey() != GROUP_RKEY {
                return Err(Invalid(
                    "group record must be the authority's, at rkey self",
                ));
            }
            Record::Group(group(value)?)
        }
    }))
}

fn tid_key(uri: &SpaceRecordUri) -> Result<(), Invalid> {
    if is_valid_tid(uri.rkey()) {
        Ok(())
    } else {
        Err(Invalid("record key must be a TID"))
    }
}

fn post(m: &Map, space: &SpaceRef) -> Result<Post, Invalid> {
    let text = string(m, "text", 0, 3000, 300)?.ok_or(Invalid("text is required"))?;
    let created_at = datetime(m, "createdAt")?;
    if let Some(f) = m.get("facets") {
        if !matches!(f, Value::Array(_)) {
            return Err(Invalid("facets must be an array"));
        }
    }
    let reply = match m.get("reply") {
        None => None,
        Some(Value::Map(r)) => {
            let root = strong_ref(r.get("root"))?;
            let parent = strong_ref(r.get("parent"))?;
            for t in [&root.target, &parent.target] {
                match t {
                    Target::Hidden(u) if !in_reach(space, u.space()) => {
                        return Err(Invalid("a hidden reply target must be in the same space"));
                    }
                    Target::Hidden(_) => {}
                    Target::Public(_) => {
                        return Err(Invalid("a hidden post can't reply to a public one"));
                    }
                }
            }
            Some(Reply { root, parent })
        }
        Some(_) => return Err(Invalid("reply must be an object")),
    };
    let (has_embed, quote) = match m.get("embed") {
        None => (false, None),
        Some(Value::Map(e)) => (true, embed(e, space)?),
        Some(_) => return Err(Invalid("embed must be an object")),
    };
    let langs = match m.get("langs") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.len() <= 3 => a
            .iter()
            .map(|l| match l {
                Value::Text(t) if is_language(t) => Ok(t.clone()),
                _ => Err(Invalid("langs entries must be language tags")),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(Invalid("langs must be an array of at most 3")),
    };
    let feeds = match m.get("feeds") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.len() <= MAX_FEEDS_PER_POST => {
            if !is_community_skey(space.skey()) {
                return Err(Invalid("only a post in a community is sent to feeds"));
            }
            a.iter()
                .map(|f| {
                    let r = strong_ref(Some(f))?;
                    match &r.target {
                        Target::Hidden(u)
                            if in_reach(space, u.space()) && u.collection() == FEED =>
                        {
                            Ok(r)
                        }
                        _ => Err(Invalid("a post's feeds are feeds in its own community")),
                    }
                })
                .collect::<Result<_, _>>()?
        }
        Some(_) => return Err(Invalid("feeds must be an array of at most 3")),
    };
    let labels = self_labels(m.get("labels"))?;
    let tags = tags(m.get("tags"))?;
    for k in ["labels", "tags"] {
        if m.get(k).is_some_and(mentions_space_uri) {
            return Err(Invalid("labels and tags may not name a hidden record"));
        }
    }
    Ok(Post {
        text,
        created_at,
        reply,
        langs,
        has_embed,
        quote,
        feeds,
        labels,
        tags,
    })
}

const SELF_LABELS: &str = "com.atproto.label.defs#selfLabels";

/// `labels`, when present: `com.atproto.label.defs#selfLabels`, with at
/// most 10 values of at most 128 bytes each. The values, in order.
pub(crate) fn self_labels(v: Option<&Value>) -> Result<Vec<String>, Invalid> {
    let m = match v {
        None => return Ok(Vec::new()),
        Some(Value::Map(m)) => m,
        Some(_) => return Err(Invalid("labels must be selfLabels")),
    };
    if !matches!(m.get("$type"), Some(Value::Text(t)) if t == SELF_LABELS) {
        return Err(Invalid("labels must be selfLabels"));
    }
    let values = match m.get("values") {
        Some(Value::Array(a)) if a.len() <= 10 => a,
        _ => return Err(Invalid("self-labels are an array of at most 10 values")),
    };
    values
        .iter()
        .map(|l| match l {
            Value::Map(l) => match l.get("val") {
                Some(Value::Text(t)) if t.len() <= 128 => Ok(t.clone()),
                _ => Err(Invalid(
                    "a self-label's val is a string of at most 128 bytes",
                )),
            },
            _ => Err(Invalid("a self-label must be an object")),
        })
        .collect()
}

/// `tags`, when present: at most 8 strings of at most 64 graphemes.
fn tags(v: Option<&Value>) -> Result<Vec<String>, Invalid> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() <= 8 => a.iter().map(|t| bounded(t, 0, 640, 64)).collect(),
        Some(_) => Err(Invalid("tags must be an array of at most 8")),
    }
}

/// `facets` or `descriptionFacets`, when present: an array of objects.
/// Their contents are rendering hints; a facet naming a hidden record is
/// refused with the record, by the caller's hidden-URI rule.
pub(crate) fn facets(v: Option<&Value>) -> Result<(), Invalid> {
    match v {
        None => Ok(()),
        Some(Value::Array(a)) if a.iter().all(|f| matches!(f, Value::Map(_))) => Ok(()),
        Some(_) => Err(Invalid("facets must be an array of objects")),
    }
}

const MEDIA: &[&str] = &[
    "app.bsky.embed.images",
    "app.bsky.embed.video",
    GALLERY,
    "app.bsky.embed.external",
];

/// Check an embed and return the record it quotes, if any. The quoted
/// strong ref's `uri` is the only place in an embed that may name a hidden
/// record, and then only a post in `space` (or its community).
fn embed(e: &Map, space: &SpaceRef) -> Result<Option<StrongRef>, Invalid> {
    let ty = match e.get("$type") {
        Some(Value::Text(t)) if EMBEDS.contains(&t.as_str()) => t.as_str(),
        _ => return Err(Invalid("unsupported embed type")),
    };
    let mut rest = e.clone();
    let quoted = match ty {
        "app.bsky.embed.record" => Some(take_ref(&mut rest)?),
        "app.bsky.embed.recordWithMedia" => {
            let mut inner = match rest.remove("record") {
                Some(Value::Map(r)) => r,
                _ => return Err(Invalid("recordWithMedia needs a record object")),
            };
            let quoted = take_ref(&mut inner)?;
            match rest.get("media") {
                Some(Value::Map(media)) => match media.get("$type") {
                    Some(Value::Text(t)) if t == GALLERY => gallery(media)?,
                    Some(Value::Text(t)) if MEDIA.contains(&t.as_str()) => {}
                    _ => return Err(Invalid("unsupported media embed type")),
                },
                _ => return Err(Invalid("recordWithMedia needs a media object")),
            }
            rest.insert("record".to_owned(), Value::Map(inner));
            Some(quoted)
        }
        GALLERY => {
            gallery(e)?;
            None
        }
        _ => None,
    };
    if mentions_space_uri(&Value::Map(rest)) {
        return Err(Invalid("an embed can't point at a hidden record"));
    }
    if let Some(q) = &quoted {
        if let Target::Hidden(u) = &q.target {
            if !in_reach(space, u.space()) || u.collection() != POST {
                return Err(Invalid("a quoted hidden post must be in the same space"));
            }
        }
    }
    Ok(quoted)
}

/// Parse `m.record` as a strong ref and remove its `uri` from `m`, so the
/// rest can be checked for hidden URIs.
fn take_ref(m: &mut Map) -> Result<StrongRef, Invalid> {
    let r = strong_ref(m.get("record"))?;
    if let Some(Value::Map(inner)) = m.get_mut("record") {
        inner.remove("uri");
    }
    Ok(r)
}

/// Check `app.bsky.embed.gallery` against its lexicon: at most 20 items,
/// each an `#image` with an `image/*` blob of at most 2 MB, alt text and an
/// aspect ratio. The items union is open, so an item of a newer type passes
/// unchecked here; the embed's hidden-URI check still covers it.
fn gallery(m: &Map) -> Result<(), Invalid> {
    let items = match m.get("items") {
        Some(Value::Array(a)) if a.len() <= MAX_GALLERY_ITEMS => a,
        _ => return Err(Invalid("a gallery's items are an array of at most 20")),
    };
    for item in items {
        let Value::Map(i) = item else {
            return Err(Invalid("a gallery item must be an object"));
        };
        match i.get("$type") {
            Some(Value::Text(t)) if t == GALLERY_IMAGE => gallery_image(i)?,
            Some(Value::Text(_)) => {}
            _ => return Err(Invalid("a gallery item needs a $type")),
        }
    }
    Ok(())
}

fn gallery_image(i: &Map) -> Result<(), Invalid> {
    let blob = match i.get("image") {
        Some(Value::Map(b)) => b,
        _ => return Err(Invalid("a gallery image needs an image blob")),
    };
    match (
        blob.get("$type"),
        blob.get("ref"),
        blob.get("mimeType"),
        blob.get("size"),
    ) {
        (
            Some(Value::Text(t)),
            Some(Value::Link(_)),
            Some(Value::Text(mime)),
            Some(Value::Integer(size)),
        ) if t == "blob" => {
            let is_image = mime
                .strip_prefix("image/")
                .is_some_and(|sub| !sub.is_empty());
            if !is_image || !(0..=MAX_GALLERY_IMAGE).contains(size) {
                return Err(Invalid("a gallery image must be image/*, at most 2 MB"));
            }
        }
        _ => return Err(Invalid("malformed blob")),
    }
    if !matches!(i.get("alt"), Some(Value::Text(_))) {
        return Err(Invalid("a gallery image needs alt text"));
    }
    let ratio = match i.get("aspectRatio") {
        Some(Value::Map(r)) => r,
        _ => return Err(Invalid("a gallery image needs an aspect ratio")),
    };
    for side in ["width", "height"] {
        if !matches!(ratio.get(side), Some(Value::Integer(n)) if *n >= 1) {
            return Err(Invalid("an aspect ratio's width and height are at least 1"));
        }
    }
    Ok(())
}

fn like(m: &Map, space: &SpaceRef) -> Result<Like, Invalid> {
    let subject = strong_ref(m.get("subject"))?;
    match &subject.target {
        Target::Hidden(u) if in_reach(space, u.space()) && u.collection() == POST => {}
        _ => return Err(Invalid("a like's subject must be a post in the same space")),
    }
    only_subject_is_hidden(m, space)?;
    Ok(Like {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

fn repost(m: &Map, space: &SpaceRef) -> Result<Repost, Invalid> {
    let subject = strong_ref(m.get("subject"))?;
    match &subject.target {
        Target::Hidden(u) if in_reach(space, u.space()) && u.collection() == POST => {}
        _ => {
            return Err(Invalid(
                "a repost's subject must be a post in the same space",
            ))
        }
    }
    only_subject_is_hidden(m, space)?;
    Ok(Repost {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

/// Check a like's or repost's `via` (a strong ref to the repost it came
/// through, as upstream) and refuse a record that names a hidden record
/// anywhere but `subject.uri` and `via.uri`: it would tell the space's
/// members that a record elsewhere exists, and where. A hidden `via` is a
/// repost in the record's own space (or, in a community, the same
/// community), like the subject; a public one is any record.
fn only_subject_is_hidden(m: &Map, space: &SpaceRef) -> Result<(), Invalid> {
    let mut rest = m.clone();
    if let Some(v) = m.get("via") {
        let via = strong_ref(Some(v))?;
        if let Target::Hidden(u) = &via.target {
            if !in_reach(space, u.space()) || u.collection() != REPOST {
                return Err(Invalid("a hidden via must be a repost in the same space"));
            }
        }
        if let Some(Value::Map(via)) = rest.get_mut("via") {
            via.remove("uri");
        }
    }
    if let Some(Value::Map(subject)) = rest.get_mut("subject") {
        subject.remove("uri");
    }
    if mentions_space_uri(&Value::Map(rest)) {
        return Err(Invalid("only the subject may name a hidden record"));
    }
    Ok(())
}

fn bookmark(m: &Map) -> Result<Bookmark, Invalid> {
    let subject = strong_ref(m.get("subject"))?;
    match &subject.target {
        Target::Hidden(u) if u.space().space_type() == SPACE_TYPE && u.collection() == POST => {}
        _ => return Err(Invalid("a bookmark's subject must be a hidden post")),
    }
    Ok(Bookmark {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

fn group(m: &Map) -> Result<Group, Invalid> {
    let name = string(m, "name", 1, 640, 64)?.ok_or(Invalid("name is required"))?;
    Ok(Group {
        name,
        description: string(m, "description", 0, 3000, 300)?,
        created_at: datetime(m, "createdAt")?,
    })
}

/// Whether `space` is an audience space whose authority writes for others:
/// a group (a TID key), followers, the authority's own community space, or
/// everyone. Not only-me, the profile, the block space or any other key.
pub(crate) fn is_audience_space(space: &SpaceRef) -> bool {
    let k = space.skey();
    space.space_type() == SPACE_TYPE
        && (is_valid_tid(k) || k == FOLLOWERS_SKEY || k == EVERYONE_SKEY || is_community_skey(k))
}

/// Whether a record in `here` may name a hidden record in `target`: the
/// same space, or, in a community space, any space of the same type and
/// community key (another member's space for the same community).
pub(crate) fn in_reach(here: &SpaceRef, target: &SpaceRef) -> bool {
    target == here
        || (is_community_skey(here.skey())
            && target.space_type() == here.space_type()
            && target.skey() == here.skey())
}

pub(crate) fn strong_ref(v: Option<&Value>) -> Result<StrongRef, Invalid> {
    let m = match v {
        Some(Value::Map(m)) => m,
        _ => return Err(Invalid("strong ref must be an object")),
    };
    let (uri, cid) = match (m.get("uri"), m.get("cid")) {
        (Some(Value::Text(u)), Some(Value::Text(c))) => (u, c),
        _ => return Err(Invalid("strong ref needs uri and cid strings")),
    };
    Ok(StrongRef {
        target: Target::parse(uri)?,
        cid: Cid::parse(cid).map_err(|_| Invalid("strong ref cid"))?,
    })
}

pub(crate) fn mentions_space_uri(v: &Value) -> bool {
    match v {
        Value::Text(t) => contains_space_uri(t),
        Value::Array(a) => a.iter().any(mentions_space_uri),
        Value::Map(m) => m.values().any(mentions_space_uri),
        _ => false,
    }
}

/// An optional string field with lexicon `minLength`/`maxLength` (UTF-8
/// bytes) and `maxGraphemes`.
pub(crate) fn string(
    m: &Map,
    key: &str,
    min: usize,
    max_bytes: usize,
    max_graphemes: usize,
) -> Result<Option<String>, Invalid> {
    match m.get(key) {
        None => Ok(None),
        Some(v) => bounded(v, min, max_bytes, max_graphemes).map(Some),
    }
}

/// A string value within byte and grapheme limits.
pub(crate) fn bounded(
    v: &Value,
    min: usize,
    max_bytes: usize,
    max_graphemes: usize,
) -> Result<String, Invalid> {
    match v {
        Value::Text(t) => {
            if t.len() < min || t.len() > max_bytes || t.graphemes(true).count() > max_graphemes {
                Err(Invalid("string length out of range"))
            } else {
                Ok(t.clone())
            }
        }
        _ => Err(Invalid("expected a string")),
    }
}

pub(crate) fn datetime(m: &Map, key: &str) -> Result<String, Invalid> {
    match m.get(key) {
        Some(Value::Text(t)) if is_datetime(t) => Ok(t.clone()),
        _ => Err(Invalid("createdAt must be an atproto datetime")),
    }
}

/// The atproto datetime profile of RFC 3339: `YYYY-MM-DDTHH:MM:SS`, an
/// optional fraction, and `Z` or a numeric offset (not `-00:00`).
pub(crate) fn is_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if b.len() < 20
        || !digits(0..4)
        || b[4] != b'-'
        || !digits(5..7)
        || b[7] != b'-'
        || !digits(8..10)
        || b[10] != b'T'
        || !digits(11..13)
        || b[13] != b':'
        || !digits(14..16)
        || b[16] != b':'
        || !digits(17..19)
    {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap_or(99);
    if !(1..=12).contains(&num(5..7))
        || !(1..=31).contains(&num(8..10))
        || num(11..13) > 23
        || num(14..16) > 59
        || num(17..19) > 60
        || &s[0..4] == "0000"
    {
        return false;
    }
    let mut i = 19;
    if b[i] == b'.' {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match &s[i..] {
        "Z" => true,
        off if off.len() == 6 => {
            let o = off.as_bytes();
            (o[0] == b'+' || o[0] == b'-')
                && o[1..3].iter().all(u8::is_ascii_digit)
                && o[3] == b':'
                && o[4..6].iter().all(u8::is_ascii_digit)
                && off != "-00:00"
        }
        _ => false,
    }
}

/// A loose BCP 47 check: alphanumeric subtags joined by `-`, primary
/// subtag 2–3 letters (or `i`/`x`).
pub(crate) fn is_language(s: &str) -> bool {
    let mut parts = s.split('-');
    let first = parts.next().unwrap_or("");
    let first_ok = (first.len() == 1 && (first == "i" || first == "x"))
        || ((2..=3).contains(&first.len()) && first.bytes().all(|c| c.is_ascii_alphabetic()));
    first_ok
        && parts
            .all(|p| !p.is_empty() && p.len() <= 8 && p.bytes().all(|c| c.is_ascii_alphanumeric()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const SKEY: &str = "3mbbbbbbbbbb2";
    const OTHER_SKEY: &str = "3mbbbbbbbbbb3";
    const RKEY: &str = "3mbaaaaaaaaa2";
    const NOW: &str = "2025-01-13T10:00:00.000Z";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn map(pairs: &[(&str, Value)]) -> Map {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn space(skey: &str) -> SpaceRef {
        SpaceRef::new(ALICE, SPACE_TYPE, skey).unwrap()
    }

    fn uri(author: &str, collection: &str, rkey: &str) -> SpaceRecordUri {
        space(SKEY).record(author, collection, rkey).unwrap()
    }

    fn sref(uri: &str) -> Value {
        let cid = Cid::for_drisl(b"subject").to_string();
        Value::Map(map(&[("uri", t(uri)), ("cid", t(&cid))]))
    }

    fn hidden_post_uri(skey: &str) -> String {
        space(skey).record(ALICE, POST, RKEY).unwrap().to_string()
    }

    fn post_with(extra: &[(&str, Value)]) -> Map {
        let mut m = map(&[("$type", t(POST)), ("text", t("hi")), ("createdAt", t(NOW))]);
        m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
        m
    }

    fn check(
        collection: &str,
        author: &str,
        rkey: &str,
        m: &Map,
    ) -> Result<Option<Record>, Invalid> {
        validate_record(&uri(author, collection, rkey), m)
    }

    #[test]
    fn plain_post() {
        let r = check(
            POST,
            BOB,
            RKEY,
            &post_with(&[("langs", Value::Array(vec![t("en")]))]),
        )
        .unwrap()
        .unwrap();
        match r {
            Record::Post(p) => {
                assert_eq!(p.text, "hi");
                assert_eq!(p.langs, ["en"]);
                assert!(p.reply.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unknown_fields_and_collections() {
        let m = post_with(&[("tags", Value::Array(vec![t("x")]))]);
        assert!(check(POST, BOB, RKEY, &m).unwrap().is_some());
        let member = map(&[("read", Value::Bool(true))]);
        assert_eq!(
            check(
                "com.atproto.memberspace.member",
                ALICE,
                "did:plc:x",
                &member
            ),
            Ok(None)
        );
    }

    fn self_labels_of(vals: &[&str]) -> Value {
        Value::Map(map(&[
            ("$type", t("com.atproto.label.defs#selfLabels")),
            (
                "values",
                Value::Array(
                    vals.iter()
                        .map(|v| Value::Map(map(&[("val", t(v))])))
                        .collect(),
                ),
            ),
        ]))
    }

    #[test]
    fn self_labels_and_tags_on_posts() {
        let tags = |ts: &[&str]| Value::Array(ts.iter().map(|x| t(x)).collect());
        let m = post_with(&[
            ("labels", self_labels_of(&["nudity", "!no-unauthenticated"])),
            ("tags", tags(&["art", "🎨"])),
        ]);
        match check(POST, BOB, RKEY, &m) {
            Ok(Some(Record::Post(p))) => {
                assert_eq!(p.labels, ["nudity", "!no-unauthenticated"]);
                assert_eq!(p.tags, ["art", "🎨"]);
            }
            other => panic!("{other:?}"),
        }
        // None of either: empty.
        match check(POST, BOB, RKEY, &post_with(&[])) {
            Ok(Some(Record::Post(p))) => assert!(p.labels.is_empty() && p.tags.is_empty()),
            other => panic!("{other:?}"),
        }
        // The limits, as upstream: 10 labels of 128 bytes, 8 tags of 64
        // graphemes.
        let ten: Vec<&str> = vec!["x"; 10];
        assert!(check(
            POST,
            BOB,
            RKEY,
            &post_with(&[("labels", self_labels_of(&ten))])
        )
        .is_ok());
        let long_tag = "a".repeat(64);
        let eight = [long_tag.as_str(); 8];
        assert!(check(POST, BOB, RKEY, &post_with(&[("tags", tags(&eight))])).is_ok());
        let mut untyped = self_labels_of(&["x"]);
        if let Value::Map(l) = &mut untyped {
            l.remove("$type");
        }
        let bare_val = Value::Map(map(&[
            ("$type", t("com.atproto.label.defs#selfLabels")),
            ("values", Value::Array(vec![t("x")])),
        ]));
        let too_long = "a".repeat(129);
        let wide_tag = "a".repeat(65);
        // Short enough for either field, so only the hidden-URI rule refuses.
        let hidden_tag = "at:space/did:plc:x".to_owned();
        for (k, v) in [
            ("tags", tags(&[hidden_tag.as_str()])),
            ("labels", self_labels_of(&[hidden_tag.as_str()])),
        ] {
            assert_eq!(
                check(POST, BOB, RKEY, &post_with(&[(k, v)])),
                Err(Invalid("labels and tags may not name a hidden record")),
                "{k}"
            );
        }
        for (k, v) in [
            ("labels", self_labels_of(&["x"; 11])),
            ("labels", self_labels_of(&[too_long.as_str()])),
            ("labels", untyped),
            ("labels", bare_val),
            ("labels", t("nudity")),
            ("tags", tags(&["a"; 9])),
            ("tags", tags(&[wide_tag.as_str()])),
            ("tags", t("art")),
        ] {
            assert!(
                check(POST, BOB, RKEY, &post_with(&[(k, v.clone())])).is_err(),
                "{k} {v:?}"
            );
        }
    }

    #[test]
    fn wrong_space_type_and_type_field() {
        let other = SpaceRef::new(ALICE, "com.example.space", SKEY).unwrap();
        let u = other.record(BOB, POST, RKEY).unwrap();
        assert!(validate_record(&u, &post_with(&[])).is_err());
        let mut m = post_with(&[]);
        m.insert("$type".into(), t(LIKE));
        assert!(check(POST, BOB, RKEY, &m).is_err());
        assert!(check(POST, BOB, "self", &post_with(&[])).is_err());
    }

    #[test]
    fn text_limits() {
        let long = "a".repeat(301);
        assert!(check(POST, BOB, RKEY, &post_with(&[("text", t(&long))])).is_err());
        // 300 graphemes of a 4-byte emoji is 1200 bytes: fine.
        let emoji = "😀".repeat(300);
        assert!(check(POST, BOB, RKEY, &post_with(&[("text", t(&emoji))])).is_ok());
        let m = map(&[("$type", t(POST)), ("createdAt", t(NOW))]);
        assert!(check(POST, BOB, RKEY, &m).is_err());
    }

    #[test]
    fn replies_stay_in_their_space() {
        let here = hidden_post_uri(SKEY);
        let there = hidden_post_uri(OTHER_SKEY);
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        let reply = |root: &str, parent: &str| {
            post_with(&[(
                "reply",
                Value::Map(map(&[("root", sref(root)), ("parent", sref(parent))])),
            )])
        };
        assert!(check(POST, BOB, RKEY, &reply(&here, &here)).is_ok());
        assert_eq!(
            check(POST, BOB, RKEY, &reply(public, public)),
            Err(Invalid("a hidden post can't reply to a public one"))
        );
        assert_eq!(
            check(POST, BOB, RKEY, &reply(public, &here)),
            Err(Invalid("a hidden post can't reply to a public one"))
        );
        assert_eq!(
            check(POST, BOB, RKEY, &reply(&there, &there)),
            Err(Invalid("a hidden reply target must be in the same space"))
        );
        assert_eq!(
            check(POST, BOB, RKEY, &reply(&here, public)),
            Err(Invalid("a hidden post can't reply to a public one"))
        );
        assert!(check(POST, BOB, RKEY, &reply("at://not a uri", &here)).is_err());
        // The old at:// form of a hidden ref is refused, never read as public.
        let (did, rest) = here["at:space/".len()..].split_once('/').unwrap();
        let old = format!("at://{did}/space/{rest}");
        assert_eq!(
            check(POST, BOB, RKEY, &reply(&old, &old)),
            Err(Invalid("malformed space record URI"))
        );
    }

    #[test]
    fn no_hidden_reply_under_a_public_post_in_any_space() {
        // In a group, followers, only-me, everyone and community space, a
        // reply naming a public parent, root or both is refused; a hidden
        // quote of the same public post, and a reply within the space, stay.
        let art = crate::community_skey(
            &crate::CommunityRef::new("did:web:app.example#umbrae_app", "art").unwrap(),
        );
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        for skey in [SKEY, FOLLOWERS_SKEY, SELF_RKEY, EVERYONE_SKEY, art.as_str()] {
            let sp = space(skey);
            // Only-me holds only its owner's own posts in practice; Alice
            // writes in all of them.
            let at = sp.record(ALICE, POST, RKEY).unwrap();
            let here = sp.record(ALICE, POST, "3mbaaaaaaaaa3").unwrap().to_string();
            let reply = |root: &str, parent: &str| {
                post_with(&[(
                    "reply",
                    Value::Map(map(&[("root", sref(root)), ("parent", sref(parent))])),
                )])
            };
            for (root, parent) in [(public, public), (public, &*here), (&*here, public)] {
                assert_eq!(
                    validate_record(&at, &reply(root, parent)),
                    Err(Invalid("a hidden post can't reply to a public one")),
                    "{skey}"
                );
            }
            assert!(validate_record(&at, &reply(&here, &here)).is_ok(), "{skey}");
            let quote = post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.record")),
                    ("record", sref(public)),
                ])),
            )]);
            assert!(
                matches!(validate_record(&at, &quote), Ok(Some(Record::Post(p))) if p.quote.is_some()),
                "{skey}"
            );
        }
    }

    #[test]
    fn embeds_never_point_at_hidden_records() {
        let quote = |u: &str| {
            post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.record")),
                    ("record", sref(u)),
                ])),
            )])
        };
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        assert!(check(POST, BOB, RKEY, &quote(public)).is_ok());
        // Quoting a post in another group, or a hidden non-post, refuses.
        assert!(check(POST, BOB, RKEY, &quote(&hidden_post_uri(OTHER_SKEY))).is_err());
        let like_uri = space(SKEY).record(ALICE, LIKE, RKEY).unwrap().to_string();
        assert!(check(POST, BOB, RKEY, &quote(&like_uri)).is_err());
        // A link card whose URL carries another group's hidden post.
        let card = post_with(&[(
            "embed",
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.external")),
                (
                    "external",
                    Value::Map(map(&[
                        (
                            "uri",
                            t(&format!(
                                "https://app.example/view?uri={}",
                                hidden_post_uri(OTHER_SKEY)
                            )),
                        ),
                        ("title", t("")),
                        ("description", t("")),
                    ])),
                ),
            ])),
        )]);
        assert!(check(POST, BOB, RKEY, &card).is_err());
        let odd = post_with(&[("embed", Value::Map(map(&[("$type", t("app.example.x"))])))]);
        assert!(check(POST, BOB, RKEY, &odd).is_err());
    }

    #[test]
    fn quotes_stay_in_their_space() {
        let same = hidden_post_uri(SKEY);
        let other = hidden_post_uri(OTHER_SKEY);
        let record = |u: &str| {
            post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.record")),
                    ("record", sref(u)),
                ])),
            )])
        };
        match check(POST, BOB, RKEY, &record(&same)).unwrap().unwrap() {
            Record::Post(p) => {
                assert_eq!(p.quote.unwrap().target.hidden().unwrap().to_string(), same)
            }
            other => panic!("{other:?}"),
        }
        assert!(check(POST, BOB, RKEY, &record(&other)).is_err());
        // The quoted post's own URI is the only slot that may name it:
        // another hidden URI elsewhere in the strong ref still refuses.
        let mut sneaky = sref(&same);
        if let Value::Map(m) = &mut sneaky {
            m.insert("note".into(), t(&other));
        }
        let sneaky = post_with(&[(
            "embed",
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.record")),
                ("record", sneaky),
            ])),
        )]);
        assert!(check(POST, BOB, RKEY, &sneaky).is_err());
        let images = Value::Map(map(&[
            ("$type", t("app.bsky.embed.images")),
            ("images", Value::Array(vec![])),
        ]));
        let with_media = |u: &str, media: Value| {
            post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.recordWithMedia")),
                    ("record", Value::Map(map(&[("record", sref(u))]))),
                    ("media", media),
                ])),
            )])
        };
        assert!(check(POST, BOB, RKEY, &with_media(&same, images.clone())).is_ok());
        assert!(check(POST, BOB, RKEY, &with_media(&other, images.clone())).is_err());
        // In recordWithMedia too, another hidden URI beside the quoted one
        // refuses: in the strong ref, or in the record wrapper around it.
        let mut in_ref = sref(&same);
        if let Value::Map(m) = &mut in_ref {
            m.insert("note".into(), t(&other));
        }
        for wrapper in [
            map(&[("record", in_ref)]),
            map(&[("record", sref(&same)), ("note", t(&other))]),
        ] {
            let m = post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.recordWithMedia")),
                    ("record", Value::Map(wrapper)),
                    ("media", images.clone()),
                ])),
            )]);
            assert!(check(POST, BOB, RKEY, &m).is_err());
        }
        // Media that names a hidden post, or that is itself a record embed.
        let card = Value::Map(map(&[
            ("$type", t("app.bsky.embed.external")),
            (
                "external",
                Value::Map(map(&[
                    ("uri", t(&other)),
                    ("title", t("")),
                    ("description", t("")),
                ])),
            ),
        ]));
        assert!(check(POST, BOB, RKEY, &with_media(&same, card)).is_err());
        // The nested record is public, so only the media type check can
        // refuse it.
        let nested = Value::Map(map(&[
            ("$type", t("app.bsky.embed.record")),
            (
                "record",
                sref("at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5"),
            ),
        ]));
        assert!(check(POST, BOB, RKEY, &with_media(&same, nested)).is_err());
        // A malformed quote refuses.
        let bare = post_with(&[(
            "embed",
            Value::Map(map(&[("$type", t("app.bsky.embed.record"))])),
        )]);
        assert!(check(POST, BOB, RKEY, &bare).is_err());
        // recordWithMedia without its record, or without its media.
        for (key, value) in [
            ("media", images.clone()),
            ("record", Value::Map(map(&[("record", sref(&same))]))),
        ] {
            let half = post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.recordWithMedia")),
                    (key, value),
                ])),
            )]);
            assert!(check(POST, BOB, RKEY, &half).is_err());
        }
    }

    #[test]
    fn reposts() {
        let repost = |u: &str| {
            map(&[
                ("$type", t(REPOST)),
                ("subject", sref(u)),
                ("createdAt", t(NOW)),
            ])
        };
        assert!(matches!(
            check(REPOST, BOB, RKEY, &repost(&hidden_post_uri(SKEY))),
            Ok(Some(Record::Repost(_)))
        ));
        assert!(check(REPOST, BOB, RKEY, &repost(&hidden_post_uri(OTHER_SKEY))).is_err());
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        assert!(check(REPOST, BOB, RKEY, &repost(public)).is_err());
        let like_uri = space(SKEY).record(ALICE, LIKE, RKEY).unwrap().to_string();
        assert!(check(REPOST, BOB, RKEY, &repost(&like_uri)).is_err());
        assert!(check(REPOST, BOB, "self", &repost(&hidden_post_uri(SKEY))).is_err());
    }

    #[test]
    fn likes_and_reposts_name_no_other_hidden_record() {
        let other = hidden_post_uri(OTHER_SKEY);
        for collection in [LIKE, REPOST] {
            let mut m = map(&[
                ("$type", t(collection)),
                ("subject", sref(&hidden_post_uri(SKEY))),
                ("createdAt", t(NOW)),
            ]);
            assert!(check(collection, BOB, RKEY, &m).is_ok());
            m.insert("via".into(), sref(&other));
            assert!(check(collection, BOB, RKEY, &m).is_err());
            m.remove("via");
            if let Some(Value::Map(s)) = m.get_mut("subject") {
                s.insert("note".into(), t(&format!("see {other}")));
            }
            assert!(check(collection, BOB, RKEY, &m).is_err());
        }
    }

    #[test]
    fn via_names_a_repost_in_the_same_space_or_a_public_record() {
        let repost_at = |skey: &str| {
            space(skey)
                .record(BOB, REPOST, "3mbaaaaaaaaa7")
                .unwrap()
                .to_string()
        };
        let public_repost =
            "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.repost/3mbaaaaaaaaa6";
        for collection in [LIKE, REPOST] {
            let with_via = |via: Value| {
                map(&[
                    ("$type", t(collection)),
                    ("subject", sref(&hidden_post_uri(SKEY))),
                    ("createdAt", t(NOW)),
                    ("via", via),
                ])
            };
            // A hidden repost in this space, and any public record.
            for ok in [repost_at(SKEY), public_repost.to_owned()] {
                assert!(
                    check(collection, BOB, RKEY, &with_via(sref(&ok))).is_ok(),
                    "{collection} {ok}"
                );
            }
            // A hidden repost in another space; a hidden non-repost here.
            let here_post = hidden_post_uri(SKEY);
            for bad in [repost_at(OTHER_SKEY), here_post] {
                assert_eq!(
                    check(collection, BOB, RKEY, &with_via(sref(&bad))),
                    Err(Invalid("a hidden via must be a repost in the same space")),
                    "{collection} {bad}"
                );
            }
            // Not a strong ref.
            assert!(check(collection, BOB, RKEY, &with_via(t(public_repost))).is_err());
            let no_cid = Value::Map(map(&[("uri", t(public_repost))]));
            assert!(check(collection, BOB, RKEY, &with_via(no_cid)).is_err());
            // A good via doesn't excuse another hidden URI beside it.
            let mut sneaky = sref(&repost_at(SKEY));
            if let Value::Map(v) = &mut sneaky {
                v.insert("note".into(), t(&repost_at(OTHER_SKEY)));
            }
            assert_eq!(
                check(collection, BOB, RKEY, &with_via(sneaky)),
                Err(Invalid("only the subject may name a hidden record"))
            );
        }
    }

    fn png_blob(mime: &str, size: i64) -> Value {
        Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_raw(b"png"))),
            ("mimeType", t(mime)),
            ("size", Value::Integer(size)),
        ]))
    }

    fn gallery_item(image: Value) -> Map {
        map(&[
            ("$type", t(GALLERY_IMAGE)),
            ("image", image),
            ("alt", t("a cat")),
            (
                "aspectRatio",
                Value::Map(map(&[
                    ("width", Value::Integer(4)),
                    ("height", Value::Integer(3)),
                ])),
            ),
        ])
    }

    fn gallery_of(items: Vec<Map>) -> Value {
        Value::Map(map(&[
            ("$type", t(GALLERY)),
            (
                "items",
                Value::Array(items.into_iter().map(Value::Map).collect()),
            ),
        ]))
    }

    #[test]
    fn gallery_embeds() {
        let good = || gallery_item(png_blob("image/png", 1000));
        let with = |embed: Value| post_with(&[("embed", embed)]);
        // One image, twenty, and none; another image type at the 2 MB limit;
        // an item of a newer type in the open union.
        let webp = gallery_item(png_blob("image/webp", MAX_GALLERY_IMAGE));
        let newer = map(&[("$type", t("app.bsky.embed.gallery#video"))]);
        for items in [
            vec![good()],
            vec![good(); MAX_GALLERY_ITEMS],
            vec![],
            vec![good(), webp, newer],
        ] {
            let n = items.len();
            match check(POST, BOB, RKEY, &with(gallery_of(items))) {
                Ok(Some(Record::Post(p))) => assert!(p.has_embed && p.quote.is_none()),
                other => panic!("{n} items: {other:?}"),
            }
        }
        // Too many items; items missing or not an array; an item that isn't
        // an object or has no $type.
        let too_many = gallery_of(vec![good(); MAX_GALLERY_ITEMS + 1]);
        let no_items = Value::Map(map(&[("$type", t(GALLERY))]));
        let not_array = Value::Map(map(&[("$type", t(GALLERY)), ("items", t("x"))]));
        let not_object = Value::Map(map(&[
            ("$type", t(GALLERY)),
            ("items", Value::Array(vec![t("x")])),
        ]));
        let mut untyped = good();
        untyped.remove("$type");
        for bad in [
            too_many,
            no_items,
            not_array,
            not_object,
            gallery_of(vec![untyped]),
        ] {
            assert!(check(POST, BOB, RKEY, &with(bad)).is_err());
        }
        // The image: over 2 MB, not image/*, a bare "image/", a negative
        // size, not a typed blob, or missing.
        let mut no_image = good();
        no_image.remove("image");
        let legacy = Value::Map(map(&[
            ("cid", t(&Cid::for_raw(b"png").to_string())),
            ("mimeType", t("image/png")),
        ]));
        for bad in [
            gallery_item(png_blob("image/png", MAX_GALLERY_IMAGE + 1)),
            gallery_item(png_blob("video/mp4", 1000)),
            gallery_item(png_blob("image/", 1000)),
            gallery_item(png_blob("image/png", -1)),
            gallery_item(legacy),
            no_image,
        ] {
            assert!(
                check(POST, BOB, RKEY, &with(gallery_of(vec![bad.clone()]))).is_err(),
                "{bad:?}"
            );
        }
        // Alt text and the aspect ratio are required, and the ratio's sides
        // are positive integers.
        for key in ["alt", "aspectRatio"] {
            let mut m = good();
            m.remove(key);
            assert!(check(POST, BOB, RKEY, &with(gallery_of(vec![m]))).is_err());
        }
        let mut alt_not_text = good();
        alt_not_text.insert("alt".into(), Value::Integer(1));
        assert!(check(POST, BOB, RKEY, &with(gallery_of(vec![alt_not_text]))).is_err());
        for (w, h) in [(0, 3), (4, -1)] {
            let mut m = good();
            m.insert(
                "aspectRatio".into(),
                Value::Map(map(&[
                    ("width", Value::Integer(w)),
                    ("height", Value::Integer(h)),
                ])),
            );
            assert!(check(POST, BOB, RKEY, &with(gallery_of(vec![m]))).is_err());
        }
        // No hidden URI anywhere in a gallery, alt text included.
        let mut leaky = good();
        leaky.insert("alt".into(), t(&format!("see {}", hidden_post_uri(SKEY))));
        assert_eq!(
            check(POST, BOB, RKEY, &with(gallery_of(vec![leaky]))),
            Err(Invalid("an embed can't point at a hidden record"))
        );
    }

    #[test]
    fn gallery_as_record_with_media() {
        let same = hidden_post_uri(SKEY);
        let with_media = |media: Value| {
            post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.recordWithMedia")),
                    ("record", Value::Map(map(&[("record", sref(&same))]))),
                    ("media", media),
                ])),
            )])
        };
        let good = gallery_item(png_blob("image/jpeg", 1000));
        match check(POST, BOB, RKEY, &with_media(gallery_of(vec![good.clone()]))) {
            Ok(Some(Record::Post(p))) => {
                assert_eq!(p.quote.unwrap().target.hidden().unwrap().to_string(), same)
            }
            other => panic!("{other:?}"),
        }
        // The gallery's own rules apply as media too.
        let mut no_alt = good.clone();
        no_alt.remove("alt");
        assert!(check(POST, BOB, RKEY, &with_media(gallery_of(vec![no_alt]))).is_err());
        assert!(check(
            POST,
            BOB,
            RKEY,
            &with_media(gallery_of(vec![good; MAX_GALLERY_ITEMS + 1]))
        )
        .is_err());
        let mut leaky = gallery_item(png_blob("image/jpeg", 1000));
        leaky.insert("alt".into(), t(&hidden_post_uri(OTHER_SKEY)));
        assert!(check(POST, BOB, RKEY, &with_media(gallery_of(vec![leaky]))).is_err());
    }

    #[test]
    fn likes() {
        let like = |u: &str| {
            map(&[
                ("$type", t(LIKE)),
                ("subject", sref(u)),
                ("createdAt", t(NOW)),
            ])
        };
        assert!(check(LIKE, BOB, RKEY, &like(&hidden_post_uri(SKEY))).is_ok());
        assert!(check(LIKE, BOB, RKEY, &like(&hidden_post_uri(OTHER_SKEY))).is_err());
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        assert!(check(LIKE, BOB, RKEY, &like(public)).is_err());
    }

    #[test]
    fn bookmarks_live_in_their_authors_only_me_space() {
        let bookmark = |u: &str| {
            map(&[
                ("$type", t(BOOKMARK)),
                ("subject", sref(u)),
                ("createdAt", t(NOW)),
            ])
        };
        let only_me = |author: &str| SpaceRef::new(author, SPACE_TYPE, "self").unwrap();
        let at = |space: &SpaceRef, author: &str, rkey: &str| {
            space.record(author, BOOKMARK, rkey).unwrap()
        };
        // Alice bookmarks a post from a group she reads, and one of her own
        // only-me posts.
        let group_post = hidden_post_uri(SKEY);
        let own = only_me(ALICE)
            .record(ALICE, POST, RKEY)
            .unwrap()
            .to_string();
        for subject in [&group_post, &own] {
            match validate_record(&at(&only_me(ALICE), ALICE, RKEY), &bookmark(subject)) {
                Ok(Some(Record::Bookmark(b))) => assert!(b.subject.target.hidden().is_some()),
                other => panic!("{other:?}"),
            }
        }
        // Not in a group space; not in someone else's only-me; not a TID key.
        assert!(check(BOOKMARK, ALICE, RKEY, &bookmark(&group_post)).is_err());
        assert!(validate_record(&at(&only_me(ALICE), BOB, RKEY), &bookmark(&group_post)).is_err());
        assert!(
            validate_record(&at(&only_me(ALICE), ALICE, "self"), &bookmark(&group_post)).is_err()
        );
        // Only hidden posts: no public posts, likes, or other space types.
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        let like = space(SKEY).record(BOB, LIKE, RKEY).unwrap().to_string();
        let elsewhere = SpaceRef::new(BOB, "com.example.space", "x")
            .unwrap()
            .record(BOB, POST, RKEY)
            .unwrap()
            .to_string();
        for bad in [public, like.as_str(), elsewhere.as_str()] {
            assert!(
                validate_record(&at(&only_me(ALICE), ALICE, RKEY), &bookmark(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn community_records_name_other_members_spaces() {
        let skey = |key: &str| {
            crate::community_skey(
                &crate::CommunityRef::new("did:web:app.example#umbrae_app", key).unwrap(),
            )
        };
        let (art, music) = (skey("art"), skey("music"));
        // Alice's post in her space; Bob writes in his own.
        let alices = SpaceRef::new(ALICE, SPACE_TYPE, &art)
            .unwrap()
            .record(ALICE, POST, RKEY)
            .unwrap()
            .to_string();
        let bobs = SpaceRef::new(BOB, SPACE_TYPE, &art).unwrap();
        let in_bobs = |collection: &str, m: &Map| {
            validate_record(&bobs.record(BOB, collection, RKEY).unwrap(), m)
        };
        let reply = |target: &str| {
            post_with(&[(
                "reply",
                Value::Map(map(&[("root", sref(target)), ("parent", sref(target))])),
            )])
        };
        let quote = |target: &str| {
            post_with(&[(
                "embed",
                Value::Map(map(&[
                    ("$type", t("app.bsky.embed.record")),
                    ("record", sref(target)),
                ])),
            )])
        };
        let subject = |collection: &str, target: &str| {
            map(&[
                ("$type", t(collection)),
                ("subject", sref(target)),
                ("createdAt", t(NOW)),
            ])
        };
        assert!(
            matches!(in_bobs(POST, &reply(&alices)), Ok(Some(Record::Post(p))) if p.reply.is_some())
        );
        assert!(
            matches!(in_bobs(POST, &quote(&alices)), Ok(Some(Record::Post(p))) if p.quote.is_some())
        );
        assert!(in_bobs(LIKE, &subject(LIKE, &alices)).is_ok());
        assert!(in_bobs(REPOST, &subject(REPOST, &alices)).is_ok());
        // A via naming Carol's repost in her space for the same community.
        let carols_repost = |skey: &str| {
            SpaceRef::new("did:plc:carolcccccccccccccccccccc", SPACE_TYPE, skey)
                .unwrap()
                .record("did:plc:carolcccccccccccccccccccc", REPOST, RKEY)
                .unwrap()
                .to_string()
        };
        for collection in [LIKE, REPOST] {
            let mut m = subject(collection, &alices);
            m.insert("via".into(), sref(&carols_repost(&art)));
            assert!(in_bobs(collection, &m).is_ok(), "{collection}");
            // Another community's repost, or a group's, is out of reach.
            for other in [carols_repost(&music), carols_repost(SKEY)] {
                m.insert("via".into(), sref(&other));
                assert!(in_bobs(collection, &m).is_err(), "{collection} {other}");
            }
        }
        // Another community's post, or a group's, is out of reach.
        for other in [
            SpaceRef::new(ALICE, SPACE_TYPE, &music).unwrap(),
            space(SKEY),
        ] {
            let there = other.record(ALICE, POST, RKEY).unwrap().to_string();
            assert!(in_bobs(POST, &reply(&there)).is_err(), "{there}");
            assert!(in_bobs(POST, &quote(&there)).is_err(), "{there}");
            assert!(in_bobs(LIKE, &subject(LIKE, &there)).is_err(), "{there}");
            assert!(
                in_bobs(REPOST, &subject(REPOST, &there)).is_err(),
                "{there}"
            );
        }
        // Another type under the same key is out of reach too.
        let list_type = SpaceRef::new(ALICE, crate::LIST_SPACE_TYPE, &art)
            .unwrap()
            .record(ALICE, POST, RKEY)
            .unwrap()
            .to_string();
        assert!(in_bobs(POST, &reply(&list_type)).is_err());
        // Outside community spaces, the same-space rule stands: Bob's group
        // can't name Alice's group of the same key.
        let alices_group = space(SKEY).record(ALICE, POST, RKEY).unwrap().to_string();
        let bobs_group = SpaceRef::new(BOB, SPACE_TYPE, SKEY).unwrap();
        let in_bobs_group =
            |m: &Map| validate_record(&bobs_group.record(BOB, POST, RKEY).unwrap(), m);
        assert!(in_bobs_group(&reply(&alices_group)).is_err());
        assert!(in_bobs_group(&quote(&alices_group)).is_err());
    }

    #[test]
    fn groups_belong_to_the_authority() {
        let g = map(&[
            ("$type", t(GROUP)),
            ("name", t("close friends")),
            ("createdAt", t(NOW)),
        ]);
        match check(GROUP, ALICE, GROUP_RKEY, &g).unwrap().unwrap() {
            Record::Group(g) => assert_eq!(g.name, "close friends"),
            other => panic!("{other:?}"),
        }
        assert!(check(GROUP, BOB, GROUP_RKEY, &g).is_err());
        assert!(check(GROUP, ALICE, RKEY, &g).is_err());
        let empty = map(&[("$type", t(GROUP)), ("name", t("")), ("createdAt", t(NOW))]);
        assert!(check(GROUP, ALICE, GROUP_RKEY, &empty).is_err());
    }

    #[test]
    fn datetimes() {
        for ok in [
            "2025-01-13T10:00:00Z",
            "2025-01-13T10:00:00.123456Z",
            "2025-01-13T10:00:00+05:30",
        ] {
            assert!(is_datetime(ok), "{ok}");
        }
        for bad in [
            "2025-01-13",
            "2025-01-13T10:00:00",
            "2025-13-13T10:00:00Z",
            "2025-01-13T10:00:00.Z",
            "2025-01-13T10:00:00-00:00",
            "2025-01-13 10:00:00Z",
            "0000-01-01T00:00:00Z",
        ] {
            assert!(!is_datetime(bad), "{bad}");
        }
    }

    #[test]
    fn languages() {
        assert!(is_language("en"));
        assert!(is_language("pt-BR"));
        assert!(is_language("zh-Hant-TW"));
        assert!(!is_language("english"));
        assert!(!is_language("en-"));
    }
}
