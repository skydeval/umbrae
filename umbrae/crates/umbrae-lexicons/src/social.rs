//! Hidden profiles, hidden follows, thread gates and post gates.
//!
//! - `tools.umbrae.profile`: one record, at `self` in the owner's profile
//!   space (key `profile`), listing its `audiences`. The serving app shows
//!   it to anyone in a listed audience. Per-audience copies elsewhere, by
//!   the owner, are legacy: read until the owner saves again.
//! - `tools.umbrae.follow`: a DID, in the follower's own only-me space.
//! - `tools.umbrae.threadgate` and `tools.umbrae.postgate`: by a post's
//!   author, in the post's space, at the post's record key. They name
//!   hidden records only in `post`, `hiddenReplies` and
//!   `detachedEmbeddingUris`, and only posts in their own space, or in a
//!   community, in any member's space for it.
//!
//! Gates are enforced where posts are shown, as on Bluesky: each member
//! writes into their own repo, so nothing stops a reply being written.

use crate::community::{community_ref, CommunityRef};
use crate::labeler::{blob, BlobRef};
use crate::validate::{
    bounded, datetime, in_reach, is_audience_space, is_datetime, mentions_space_uri, self_labels,
    string, strong_ref, Invalid, StrongRef, Target,
};
use crate::{
    BLOCKS_SKEY, BSKY_POST, POST, PRIVATE_SPACE_TYPE, PROFILE_SKEY, SELF_RKEY, SPACE_TYPE,
    STARTERPACK,
};

/// A public starter pack, as a follow's `via` may name it.
const BSKY_STARTERPACK: &str = "app.bsky.graph.starterpack";
use std::collections::BTreeMap;
use umbrae_core::drisl::Value;
use umbrae_core::uri::{is_space_uri, is_valid_did, is_valid_tid, SpaceRecordUri, SpaceRef};

type Map = BTreeMap<String, Value>;

pub const RULE_MENTION: &str = "tools.umbrae.threadgate#mentionRule";
pub const RULE_FOLLOWING: &str = "tools.umbrae.threadgate#followingRule";
pub const RULE_FOLLOWER: &str = "tools.umbrae.threadgate#followerRule";
pub const RULE_LIST: &str = "tools.umbrae.threadgate#listRule";
pub const RULE_DISABLE: &str = "tools.umbrae.postgate#disableRule";

/// At most this many audiences on one profile.
pub const MAX_PROFILE_AUDIENCES: usize = 100;
pub const AUDIENCE_FOLLOWERS: &str = "tools.umbrae.profile#followersAudience";
pub const AUDIENCE_GROUP: &str = "tools.umbrae.profile#groupAudience";
pub const AUDIENCE_COMMUNITY: &str = "tools.umbrae.profile#communityAudience";
pub const AUDIENCE_EVERYONE: &str = "tools.umbrae.profile#everyoneAudience";
pub const AUDIENCE_PRIVATE: &str = "tools.umbrae.profile#privateAudience";

/// At most this many profile links, as on the public profile.
pub const MAX_PROFILE_LINKS: usize = 10;
/// A link title's limit in graphemes, as on the public profile.
pub const MAX_LINK_TITLE: usize = 30;
/// At most this many pronoun sets, as in `app.nearhorizon.actor.pronouns`.
pub const MAX_PRONOUN_SETS: usize = 10;
/// At most this many forms in one pronoun set.
pub const MAX_PRONOUN_FORMS: usize = 12;

/// An account's hidden profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    pub display_name: Option<String>,
    pub description: Option<String>,
    /// The short form, for simple readers.
    pub pronouns: Option<String>,
    /// The full sets, as in `app.nearhorizon.actor.pronouns`. Empty sets
    /// show nothing, and hide the short form too.
    pub pronoun_sets: Option<Vec<PronounSet>>,
    /// `all` or `firstOnly`; anything else, or none, reads as `all`.
    pub pronoun_display_mode: Option<String>,
    pub website: Option<String>,
    /// Up to [`MAX_PROFILE_LINKS`], https only.
    pub links: Vec<ProfileLink>,
    pub avatar: Option<BlobRef>,
    pub avatar_alt: Option<String>,
    pub banner: Option<BlobRef>,
    pub banner_alt: Option<String>,
    pub created_at: String,
    /// When it last changed. Breaks ties between legacy copies.
    pub updated_at: Option<String>,
    /// Who may see it. `Some` exactly when the record is in the owner's
    /// profile space; `None` for a legacy per-audience copy. Unknown
    /// audience types are dropped, so they grant nothing.
    pub audiences: Option<Vec<Audience>>,
    /// A pinned post: a public `app.bsky.feed.post`, a `tools.umbrae.post`
    /// by the owner in one of its own `tools.umbrae.space` spaces, or the
    /// owner's `app.bsky.feed.post` in its private space (either form).
    /// Show it only to a viewer who may see that post
    /// (`umbrae::profile::can_view_pinned_post`).
    pub pinned_post: Option<StrongRef>,
    /// Self-label values, as on the public profile. At most 10.
    pub labels: Vec<String>,
}

impl Profile {
    /// Every blob the profile refers to: avatar, banner and link icons. A
    /// serving app serves a profile blob only if it's one of these.
    pub fn blobs(&self) -> impl Iterator<Item = &BlobRef> {
        self.avatar
            .iter()
            .chain(self.banner.iter())
            .chain(self.links.iter().filter_map(|l| l.icon.as_ref()))
    }
}

/// One audience a profile is shown to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Audience {
    /// The owner's approved followers: members of its followers space.
    Followers,
    /// Members of one of the owner's own groups.
    Group(SpaceRef),
    /// Members of a community the owner belongs to, readers and writers,
    /// while the owner is still a member. Only the community's own app
    /// serves it.
    Community(CommunityRef),
    /// Anyone the serving app admits.
    Everyone,
    /// Whoever passes the owner's private-account rules. Only the serving
    /// app of the owner's private space serves it.
    Private,
}

/// One pronoun set: its forms, such as `["she", "her"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PronounSet {
    pub forms: Vec<String>,
}

/// One profile link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileLink {
    /// An https URL. Readers also hide general-purpose shorteners and
    /// duplicates when showing links, as the public side does.
    pub url: String,
    pub title: Option<String>,
    /// The site's icon, served through space `getBlob`.
    pub icon: Option<BlobRef>,
}

/// A hidden block: the native `app.bsky.graph.block`, at a TID in its
/// owner's block space. Nobody but the owner and the apps it hands the
/// space to reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Block {
    /// The blocked account, never the owner.
    pub subject: String,
    pub created_at: String,
}

/// A hidden status: the native `app.bsky.actor.status`, at `self` in the
/// owner's profile space, shown exactly where the profile is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// Such as [`crate::STATUS_LIVE`]. A value the reader doesn't
    /// recognise shows nothing.
    pub status: String,
    /// The external embed's https `uri`, if any.
    pub external: Option<String>,
    /// The external embed's thumb, served through `getProfileBlob` while
    /// the status shows.
    pub thumb: Option<BlobRef>,
    /// How long it lasts; without it, the reader applies its own limit.
    pub duration_minutes: Option<i64>,
    pub created_at: String,
}

impl Status {
    /// The blobs the status refers to: its thumb.
    pub fn blobs(&self) -> impl Iterator<Item = &BlobRef> {
        self.thumb.iter()
    }
}

/// A hidden verification: the native `app.bsky.graph.verification`, by an
/// audience space's authority, at a TID. A vouch to that audience; a reader
/// treats it as a verification only from a verifier it trusts, and only
/// while the subject's current public handle and display name match.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verification {
    /// The verified account, never the authority.
    pub subject: String,
    pub handle: String,
    pub display_name: String,
    pub created_at: String,
}

/// A hidden follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Follow {
    pub subject: String,
    pub created_at: String,
}

/// Who may reply.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplyRule {
    Mention,
    /// The author's public or hidden follows.
    Following,
    /// Members of the author's followers space.
    Follower,
    /// One of the author's own personal lists, by record key.
    List(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threadgate {
    pub post: SpaceRecordUri,
    /// `None`: everyone who can see the post. Empty: nobody but the post's
    /// author. Rule types this reader doesn't know are dropped, so they
    /// admit nobody.
    pub allow: Option<Vec<ReplyRule>>,
    pub hidden_replies: Vec<SpaceRecordUri>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Postgate {
    pub post: SpaceRecordUri,
    pub detached_embedding_uris: Vec<SpaceRecordUri>,
    /// Quoting is turned off.
    pub disable_quotes: bool,
    pub created_at: String,
}

pub(crate) fn profile(m: &Map, uri: &SpaceRecordUri) -> Result<Profile, Invalid> {
    let space = uri.space();
    if uri.rkey() != SELF_RKEY || space.skey() == SELF_RKEY {
        return Err(Invalid("a hidden profile is at self, never in only-me"));
    }
    let audiences = if space.skey() == PROFILE_SKEY {
        // The one profile: by the owner, in its own profile space.
        if uri.author() != space.authority() {
            return Err(Invalid("a profile space holds only its owner's profile"));
        }
        Some(audiences(m.get("audiences"), space.authority())?)
    } else {
        // A legacy copy: the owner's followers space, a group, or its
        // everyone space, by the authority.
        if uri.author() != space.authority() {
            return Err(Invalid(
                "a hidden profile is its owner's, at self, in an audience space it writes to",
            ));
        }
        if m.contains_key("audiences") {
            return Err(Invalid(
                "only the profile in the profile space lists audiences",
            ));
        }
        None
    };
    // Audiences name spaces, and the pinned post's URI may name a post;
    // nothing else in a profile may name anything hidden.
    let pinned_post = pinned_post(m.get("pinnedPost"), space.authority())?;
    let mut rest = m.clone();
    rest.remove("audiences");
    if let Some(Value::Map(p)) = rest.get_mut("pinnedPost") {
        p.remove("uri");
    }
    let m = &rest;
    no_hidden(m)?;
    let website = string(m, "website", 0, 2048, 2048)?;
    if let Some(w) = &website {
        if !is_https(w) {
            return Err(Invalid("website must be an https URL"));
        }
    }
    Ok(Profile {
        display_name: string(m, "displayName", 0, 640, 64)?,
        description: string(m, "description", 0, 2560, 256)?,
        pronouns: string(m, "pronouns", 0, 200, 20)?,
        pronoun_sets: pronoun_sets(m.get("pronounSets"))?,
        pronoun_display_mode: string(m, "pronounDisplayMode", 1, 64, 64)?,
        website,
        links: links(m.get("links"))?,
        avatar: blob(m.get("avatar"))?,
        avatar_alt: string(m, "avatarAlt", 1, 20000, 2000)?,
        banner: blob(m.get("banner"))?,
        banner_alt: string(m, "bannerAlt", 1, 20000, 2000)?,
        created_at: datetime(m, "createdAt")?,
        updated_at: match m.get("updatedAt") {
            None => None,
            Some(Value::Text(t)) if is_datetime(t) => Some(t.clone()),
            Some(_) => return Err(Invalid("updatedAt must be an atproto datetime")),
        },
        audiences,
        pinned_post,
        labels: self_labels(m.get("labels"))?,
    })
}

/// A profile's `pinnedPost`: a strong ref to a public `app.bsky.feed.post`,
/// to `owner`'s `tools.umbrae.post` in one of its own `tools.umbrae.space`
/// spaces, or to `owner`'s `app.bsky.feed.post` in its private space.
fn pinned_post(v: Option<&Value>, owner: &str) -> Result<Option<StrongRef>, Invalid> {
    if v.is_none() {
        return Ok(None);
    }
    let r = strong_ref(v)?;
    let ok = match &r.target {
        Target::Public(p) => p.collection == BSKY_POST,
        Target::Hidden(u) => {
            let s = u.space();
            let own = u.author() == owner && s.authority() == owner;
            let umbrae = s.space_type() == SPACE_TYPE && u.collection() == POST;
            let private = s.space_type() == PRIVATE_SPACE_TYPE
                && s.skey() == SELF_RKEY
                && u.collection() == BSKY_POST;
            own && (umbrae || private)
        }
    };
    if ok {
        Ok(Some(r))
    } else {
        Err(Invalid(
            "a pinned post is a public post, or the owner's own hidden or private post",
        ))
    }
}

/// The audience list. Required; may be empty (the owner alone). Groups
/// must be the owner's own; duplicates and malformed entries refuse;
/// unknown types are dropped when read, so they grant nothing. A client
/// edits the raw record, writing back entries it doesn't recognise unchanged:
/// rebuilding the record from the parsed [`Profile`] would delete them.
fn audiences(v: Option<&Value>, owner: &str) -> Result<Vec<Audience>, Invalid> {
    let Some(Value::Array(items)) = v else {
        return Err(Invalid("the profile lists its audiences"));
    };
    if items.len() > MAX_PROFILE_AUDIENCES {
        return Err(Invalid("too many audiences"));
    }
    let mut out = Vec::new();
    for item in items {
        let Value::Map(a) = item else {
            return Err(Invalid("an audience must be an object"));
        };
        let space = || match a.get("space") {
            Some(Value::Text(t)) => SpaceRef::parse(t)
                .ok()
                .filter(|s| s.space_type() == SPACE_TYPE)
                .ok_or(Invalid("an audience names an Umbrae space")),
            _ => Err(Invalid("an audience names an Umbrae space")),
        };
        let audience = match rule_type(a) {
            Some(AUDIENCE_FOLLOWERS) => Audience::Followers,
            Some(AUDIENCE_EVERYONE) => Audience::Everyone,
            Some(AUDIENCE_PRIVATE) => Audience::Private,
            Some(AUDIENCE_GROUP) => {
                let s = space()?;
                if s.authority() != owner || !is_valid_tid(s.skey()) {
                    return Err(Invalid("a group audience is one of the owner's own groups"));
                }
                Audience::Group(s)
            }
            Some(AUDIENCE_COMMUNITY) => Audience::Community(community_ref(a.get("community"))?),
            Some(_) => continue,
            None => return Err(Invalid("an audience must have a $type")),
        };
        if out.contains(&audience) {
            return Err(Invalid("an audience is listed twice"));
        }
        out.push(audience);
    }
    Ok(out)
}

fn is_https(url: &str) -> bool {
    url.len() > "https://".len()
        && url.len() <= 2048
        && url.starts_with("https://")
        && !url.contains(char::is_whitespace)
}

fn pronoun_sets(v: Option<&Value>) -> Result<Option<Vec<PronounSet>>, Invalid> {
    let sets = match v {
        None => return Ok(None),
        Some(Value::Array(a)) if a.len() <= MAX_PRONOUN_SETS => a,
        Some(_) => return Err(Invalid("pronounSets must be at most 10 sets")),
    };
    sets.iter()
        .map(|s| {
            let forms = match s {
                Value::Map(s) => match s.get("forms") {
                    Some(Value::Array(f)) if (1..=MAX_PRONOUN_FORMS).contains(&f.len()) => f,
                    _ => return Err(Invalid("a pronoun set has 1 to 12 forms")),
                },
                _ => return Err(Invalid("a pronoun set must be an object")),
            };
            Ok(PronounSet {
                forms: forms
                    .iter()
                    .map(|f| bounded(f, 1, 64, 24))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

fn links(v: Option<&Value>) -> Result<Vec<ProfileLink>, Invalid> {
    let links = match v {
        None => return Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() <= MAX_PROFILE_LINKS => a,
        Some(_) => return Err(Invalid("links must be at most 10")),
    };
    links
        .iter()
        .map(|l| {
            let Value::Map(l) = l else {
                return Err(Invalid("a link must be an object"));
            };
            let url = match l.get("url") {
                Some(u) => bounded(u, 1, 2048, 2048)?,
                None => return Err(Invalid("a link needs a url")),
            };
            if !is_https(&url) {
                return Err(Invalid("a link must be an https URL"));
            }
            Ok(ProfileLink {
                url,
                title: string(l, "title", 1, 300, MAX_LINK_TITLE)?,
                icon: blob(l.get("icon"))?,
            })
        })
        .collect()
}

pub(crate) fn block(m: &Map, uri: &SpaceRecordUri) -> Result<Block, Invalid> {
    let space = uri.space();
    if space.skey() != BLOCKS_SKEY || uri.author() != space.authority() {
        return Err(Invalid("a hidden block lives in its owner's block space"));
    }
    if !is_valid_tid(uri.rkey()) {
        return Err(Invalid("record key must be a TID"));
    }
    no_hidden(m)?;
    let subject = match m.get("subject") {
        Some(Value::Text(d)) if is_valid_did(d) && d != space.authority() => d.clone(),
        _ => return Err(Invalid("a block's subject is a DID other than its owner's")),
    };
    Ok(Block {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

pub(crate) fn verification(m: &Map, uri: &SpaceRecordUri) -> Result<Verification, Invalid> {
    let space = uri.space();
    if !is_audience_space(space) || uri.author() != space.authority() {
        return Err(Invalid(
            "a verification is by the authority of a group, followers, community or everyone space",
        ));
    }
    if !is_valid_tid(uri.rkey()) {
        return Err(Invalid("record key must be a TID"));
    }
    no_hidden(m)?;
    let subject = match m.get("subject") {
        Some(Value::Text(d)) if is_valid_did(d) && d != space.authority() => d.clone(),
        _ => {
            return Err(Invalid(
                "a verification's subject is a DID other than the authority's",
            ))
        }
    };
    let handle = match m.get("handle") {
        Some(Value::Text(h)) if is_handle(h) => h.clone(),
        _ => return Err(Invalid("a verification needs the subject's handle")),
    };
    let display_name = match m.get("displayName") {
        Some(Value::Text(n)) => n.clone(),
        _ => return Err(Invalid("a verification needs the subject's display name")),
    };
    Ok(Verification {
        subject,
        handle,
        display_name,
        created_at: datetime(m, "createdAt")?,
    })
}

/// The atproto handle syntax: at most 253 characters, two or more labels of
/// letters, digits and hyphens, none starting or ending with a hyphen, the
/// last not starting with a digit.
pub(crate) fn is_handle(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    h.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && labels
            .last()
            .is_some_and(|l| l.as_bytes()[0].is_ascii_alphabetic())
}

const EXTERNAL: &str = "app.bsky.embed.external";

pub(crate) fn status(m: &Map, uri: &SpaceRecordUri) -> Result<Status, Invalid> {
    let space = uri.space();
    if space.skey() != PROFILE_SKEY || uri.author() != space.authority() || uri.rkey() != SELF_RKEY
    {
        return Err(Invalid(
            "a hidden status is its owner's, at self in the profile space",
        ));
    }
    no_hidden(m)?;
    let status = match m.get("status") {
        Some(Value::Text(s)) if !s.is_empty() => s.clone(),
        _ => return Err(Invalid("a status needs a status value")),
    };
    let duration_minutes = match m.get("durationMinutes") {
        None => None,
        Some(Value::Integer(n)) if *n >= 1 => Some(*n),
        Some(_) => return Err(Invalid("durationMinutes is a positive integer")),
    };
    // The PDS takes any embed here (the union is open); Umbrae takes only
    // an external one, with an https link.
    let (external, thumb) = match m.get("embed") {
        None => (None, None),
        Some(Value::Map(e)) => {
            if !matches!(e.get("$type"), Some(Value::Text(t)) if t == EXTERNAL) {
                return Err(Invalid("a status embed is app.bsky.embed.external only"));
            }
            let Some(Value::Map(x)) = e.get("external") else {
                return Err(Invalid("an external embed needs external"));
            };
            let link = match x.get("uri") {
                Some(Value::Text(u)) if is_https(u) => u.clone(),
                _ => return Err(Invalid("a status link must be an https URL")),
            };
            (Some(link), blob(x.get("thumb"))?)
        }
        Some(_) => return Err(Invalid("embed must be an object")),
    };
    Ok(Status {
        status,
        external,
        thumb,
        duration_minutes,
        created_at: datetime(m, "createdAt")?,
    })
}

pub(crate) fn follow(m: &Map, uri: &SpaceRecordUri) -> Result<Follow, Invalid> {
    let space = uri.space();
    if space.skey() != SELF_RKEY || uri.author() != space.authority() {
        return Err(Invalid(
            "a hidden follow lives in its owner's only-me space",
        ));
    }
    // `via`, as upstream, names the starter pack the follow came from: a
    // hidden one by its at:space URI, or a public one. Checked, not
    // returned (`Follow` is exhaustive). Nothing else names a hidden record.
    let mut rest = m.clone();
    if let Some(v) = m.get("via") {
        let via = strong_ref(Some(v))?;
        let ok = match &via.target {
            Target::Hidden(u) => {
                u.space().space_type() == SPACE_TYPE && u.collection() == STARTERPACK
            }
            Target::Public(p) => p.collection == BSKY_STARTERPACK,
        };
        if !ok {
            return Err(Invalid("a follow's via is a starter pack"));
        }
        if let Some(Value::Map(x)) = rest.get_mut("via") {
            x.remove("uri");
        }
    }
    no_hidden(&rest)?;
    let subject = match m.get("subject") {
        Some(Value::Text(d)) if is_valid_did(d) => d.clone(),
        _ => return Err(Invalid("a follow's subject must be a DID")),
    };
    Ok(Follow {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

pub(crate) fn threadgate(m: &Map, uri: &SpaceRecordUri) -> Result<Threadgate, Invalid> {
    let post = gated_post(m, uri)?;
    let hidden_replies = posts_here(m.get("hiddenReplies"), uri.space(), 300)?;
    let allow = match m.get("allow") {
        None => None,
        // An unknown rule type is dropped, so it admits nobody: the gate
        // keeps its known rules (fail closed).
        Some(Value::Array(rules)) if rules.len() <= 5 => Some(
            rules
                .iter()
                .map(reply_rule)
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect(),
        ),
        Some(_) => return Err(Invalid("allow must be an array of at most 5 rules")),
    };
    let mut rest = m.clone();
    for k in ["post", "hiddenReplies"] {
        rest.remove(k);
    }
    no_hidden(&rest)?;
    Ok(Threadgate {
        post,
        allow,
        hidden_replies,
        created_at: datetime(m, "createdAt")?,
    })
}

pub(crate) fn postgate(m: &Map, uri: &SpaceRecordUri) -> Result<Postgate, Invalid> {
    let post = gated_post(m, uri)?;
    let detached_embedding_uris = posts_here(m.get("detachedEmbeddingUris"), uri.space(), 50)?;
    let disable_quotes = match m.get("embeddingRules") {
        None => false,
        Some(Value::Array(rules)) if rules.len() <= 5 => {
            // An unknown rule type disables nothing; the known one must be
            // exactly the disable rule.
            let mut disable = false;
            for r in rules {
                match r {
                    Value::Map(r) if rule_type(r) == Some(RULE_DISABLE) => {
                        if r.len() != 1 {
                            return Err(Invalid("a disable rule carries nothing else"));
                        }
                        disable = true;
                    }
                    Value::Map(r) if rule_type(r).is_some() => {}
                    _ => return Err(Invalid("an embedding rule is an object with a $type")),
                }
            }
            disable
        }
        Some(_) => return Err(Invalid("embeddingRules must be an array of at most 5")),
    };
    let mut rest = m.clone();
    for k in ["post", "detachedEmbeddingUris"] {
        rest.remove(k);
    }
    no_hidden(&rest)?;
    Ok(Postgate {
        post,
        detached_embedding_uris,
        disable_quotes,
        created_at: datetime(m, "createdAt")?,
    })
}

/// A gate's `post`: the post at the gate's own record key, by the gate's
/// author, in the gate's space.
fn gated_post(m: &Map, uri: &SpaceRecordUri) -> Result<SpaceRecordUri, Invalid> {
    if !is_valid_tid(uri.rkey()) {
        return Err(Invalid("record key must be a TID"));
    }
    let want = uri
        .space()
        .record(uri.author(), POST, uri.rkey())
        .map_err(|_| Invalid("malformed space record URI"))?;
    match m.get("post") {
        Some(Value::Text(s)) if SpaceRecordUri::parse(s).ok().as_ref() == Some(&want) => Ok(want),
        _ => Err(Invalid(
            "a gate's post is its author's post in the same space, at the same key",
        )),
    }
}

/// An optional array of URIs of posts in `space`, or in a community space,
/// in any member's space for that community.
fn posts_here(
    v: Option<&Value>,
    space: &SpaceRef,
    max: usize,
) -> Result<Vec<SpaceRecordUri>, Invalid> {
    let a = match v {
        None => return Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() <= max => a,
        Some(_) => return Err(Invalid("too many or malformed post URIs")),
    };
    a.iter()
        .map(|v| match v {
            Value::Text(s) if is_space_uri(s) => match SpaceRecordUri::parse(s) {
                Ok(u) if in_reach(space, u.space()) && u.collection() == POST => Ok(u),
                _ => Err(Invalid("a gated post must be in the same space")),
            },
            _ => Err(Invalid("a gated post must be in the same space")),
        })
        .collect()
}

/// A reply rule; `None` for a rule type this reader doesn't know, which
/// admits nobody.
fn reply_rule(v: &Value) -> Result<Option<ReplyRule>, Invalid> {
    let r = match v {
        Value::Map(r) => r,
        _ => return Err(Invalid("a reply rule must be an object")),
    };
    match rule_type(r) {
        Some(RULE_MENTION) => Ok(Some(ReplyRule::Mention)),
        Some(RULE_FOLLOWING) => Ok(Some(ReplyRule::Following)),
        Some(RULE_FOLLOWER) => Ok(Some(ReplyRule::Follower)),
        Some(RULE_LIST) => match r.get("list") {
            Some(Value::Text(k)) if is_valid_tid(k) => Ok(Some(ReplyRule::List(k.clone()))),
            _ => Err(Invalid(
                "a list rule names the author's own list by TID key",
            )),
        },
        Some(_) => Ok(None),
        None => Err(Invalid("a reply rule has a $type")),
    }
}

fn rule_type(r: &Map) -> Option<&str> {
    match r.get("$type") {
        Some(Value::Text(t)) => Some(t.as_str()),
        _ => None,
    }
}

fn no_hidden(m: &Map) -> Result<(), Invalid> {
    if mentions_space_uri(&Value::Map(m.clone())) {
        Err(Invalid("this record may not name a hidden record"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        validate_record, Record, EVERYONE_SKEY, FOLLOW, FOLLOWERS_SKEY, POSTGATE, PROFILE,
        SPACE_TYPE, THREADGATE,
    };
    use umbrae_core::cid::Cid;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const GROUP: &str = "3mbbbbbbbbbb2";
    const OTHER: &str = "3mbbbbbbbbbb3";
    const RKEY: &str = "3mbaaaaaaaaa2";
    const NOW: &str = "2025-01-20T10:00:00Z";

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

    fn at(skey: &str, author: &str, collection: &str, rkey: &str) -> SpaceRecordUri {
        space(skey).record(author, collection, rkey).unwrap()
    }

    fn arr(items: &[String]) -> Value {
        Value::Array(items.iter().map(|s| t(s)).collect())
    }

    fn rule(ty: &str) -> Value {
        Value::Map(map(&[("$type", t(ty))]))
    }

    fn community_of(key: &str) -> String {
        crate::community_skey(
            &crate::CommunityRef::new("did:web:app.example#umbrae_app", key).unwrap(),
        )
    }

    fn community() -> String {
        community_of("art")
    }

    #[test]
    fn gates_in_a_community_name_other_members_spaces() {
        let art = community();
        // Bob gates his post in his own space; the replies and quotes it
        // names are in Alice's.
        let bobs = SpaceRef::new(BOB, SPACE_TYPE, &art).unwrap();
        let post = bobs.record(BOB, POST, RKEY).unwrap().to_string();
        let alices = at(&art, ALICE, POST, "3mbaaaaaaaaa3").to_string();
        let gate = |collection: &str, field: &str, uri: &str| {
            map(&[
                ("$type", t(collection)),
                ("post", t(&post)),
                (field, arr(&[uri.to_owned()])),
                ("createdAt", t(NOW)),
            ])
        };
        let tg = bobs.record(BOB, THREADGATE, RKEY).unwrap();
        let pg = bobs.record(BOB, POSTGATE, RKEY).unwrap();
        assert!(matches!(
            validate_record(&tg, &gate(THREADGATE, "hiddenReplies", &alices)),
            Ok(Some(Record::Threadgate(g))) if g.hidden_replies.len() == 1
        ));
        assert!(matches!(
            validate_record(&pg, &gate(POSTGATE, "detachedEmbeddingUris", &alices)),
            Ok(Some(Record::Postgate(g))) if g.detached_embedding_uris.len() == 1
        ));
        // Not another community's, and not a group's.
        for other in [
            at(&community_of("music"), ALICE, POST, "3mbaaaaaaaaa3").to_string(),
            at(GROUP, ALICE, POST, "3mbaaaaaaaaa3").to_string(),
        ] {
            assert!(validate_record(&tg, &gate(THREADGATE, "hiddenReplies", &other)).is_err());
            assert!(
                validate_record(&pg, &gate(POSTGATE, "detachedEmbeddingUris", &other)).is_err()
            );
        }
        // Outside communities the same-space rule stands, even for a space
        // of the same key in another repo.
        let bobs_group = SpaceRef::new(BOB, SPACE_TYPE, GROUP).unwrap();
        let mut in_group = gate(
            THREADGATE,
            "hiddenReplies",
            &at(GROUP, ALICE, POST, "3mbaaaaaaaaa3").to_string(),
        );
        in_group.insert(
            "post".into(),
            t(&bobs_group.record(BOB, POST, RKEY).unwrap().to_string()),
        );
        assert!(validate_record(
            &bobs_group.record(BOB, THREADGATE, RKEY).unwrap(),
            &in_group
        )
        .is_err());
    }

    #[test]
    fn hidden_profile_only_in_the_followers_space() {
        let avatar = Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_drisl(b"img"))),
            ("mimeType", t("image/png")),
            ("size", Value::Integer(10)),
        ]));
        let p = map(&[
            ("$type", t(PROFILE)),
            ("displayName", t("Alice")),
            ("pronouns", t("she/her")),
            ("website", t("https://example.com")),
            ("avatar", avatar),
            ("createdAt", t(NOW)),
        ]);
        assert!(matches!(
            validate_record(&at(FOLLOWERS_SKEY, ALICE, PROFILE, "self"), &p),
            Ok(Some(Record::Profile(pr))) if pr.avatar.is_some()
        ));
        // Images: png, jpeg or webp, at most 1 MB, for the avatar and banner.
        let img = |mime: &str, size: i64| {
            Value::Map(map(&[
                ("$type", t("blob")),
                ("ref", Value::Link(Cid::for_drisl(b"img"))),
                ("mimeType", t(mime)),
                ("size", Value::Integer(size)),
            ]))
        };
        for field in ["avatar", "banner"] {
            for (mime, size, ok) in [
                ("image/png", 10, true),
                ("image/jpeg", 10, true),
                ("image/webp", 1_000_000, true),
                ("image/gif", 10, false),
                ("image/webp", 1_000_001, false),
            ] {
                let mut q = p.clone();
                q.insert(field.into(), img(mime, size));
                assert_eq!(
                    validate_record(&at(FOLLOWERS_SKEY, ALICE, PROFILE, "self"), &q).is_ok(),
                    ok,
                    "{field} {mime} {size}"
                );
            }
        }
        // One copy per audience: followers, a group, everyone.
        for uri in [
            at(GROUP, ALICE, PROFILE, "self"),
            at(EVERYONE_SKEY, ALICE, PROFILE, "self"),
        ] {
            assert!(validate_record(&uri, &p).is_ok(), "{uri}");
        }
        // Not in only-me, not someone else's elsewhere (a member's copy in
        // a community space included), not at a TID.
        for uri in [
            at("self", ALICE, PROFILE, "self"),
            at(&community(), BOB, PROFILE, "self"),
            at(GROUP, BOB, PROFILE, "self"),
            at(EVERYONE_SKEY, BOB, PROFILE, "self"),
            at(FOLLOWERS_SKEY, BOB, PROFILE, "self"),
            at(FOLLOWERS_SKEY, ALICE, PROFILE, RKEY),
        ] {
            assert!(validate_record(&uri, &p).is_err(), "{uri}");
        }
        let at_f = at(FOLLOWERS_SKEY, ALICE, PROFILE, "self");
        for (k, v) in [
            ("website", "http://example.com"),
            ("website", "https://"),
            ("pronouns", "a very long pronoun string indeed"),
        ] {
            let mut bad = p.clone();
            bad.insert(k.into(), t(v));
            assert!(validate_record(&at_f, &bad).is_err(), "{k}={v}");
        }
        let mut leak = p.clone();
        leak.insert(
            "description".into(),
            t(&at(GROUP, ALICE, POST, RKEY).to_string()),
        );
        assert!(validate_record(&at_f, &leak).is_err());
    }

    #[test]
    fn profile_pronoun_sets_links_and_alt_text() {
        let icon = Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_drisl(b"ico"))),
            ("mimeType", t("image/png")),
            ("size", Value::Integer(10)),
        ]));
        let set = |forms: &[&str]| {
            Value::Map(map(&[(
                "forms",
                Value::Array(forms.iter().map(|f| t(f)).collect()),
            )]))
        };
        let link = |url: &str, title: Option<&str>, icon: Option<Value>| {
            let mut l = map(&[("url", t(url))]);
            if let Some(x) = title {
                l.insert("title".into(), t(x));
            }
            if let Some(i) = icon {
                l.insert("icon".into(), i);
            }
            Value::Map(l)
        };
        let p = map(&[
            ("$type", t(PROFILE)),
            ("pronouns", t("she/they")),
            (
                "pronounSets",
                Value::Array(vec![set(&["she", "her"]), set(&["they", "them"])]),
            ),
            ("pronounDisplayMode", t("firstOnly")),
            (
                "links",
                Value::Array(vec![
                    link("https://example.com/a", Some("Shop"), Some(icon)),
                    link("https://example.org", None, None),
                ]),
            ),
            ("avatarAlt", t("A cat on a keyboard")),
            ("bannerAlt", t("Mountains")),
            ("createdAt", t(NOW)),
        ]);
        let at_f = at(FOLLOWERS_SKEY, ALICE, PROFILE, "self");
        let Ok(Some(Record::Profile(pr))) = validate_record(&at_f, &p) else {
            panic!("profile should validate");
        };
        assert_eq!(pr.pronoun_sets.as_ref().map(Vec::len), Some(2));
        assert_eq!(pr.pronoun_sets.unwrap()[1].forms, ["they", "them"]);
        assert_eq!(pr.pronoun_display_mode.as_deref(), Some("firstOnly"));
        assert_eq!(pr.links.len(), 2);
        assert!(pr.links[0].icon.is_some() && pr.links[1].title.is_none());
        assert_eq!(pr.avatar_alt.as_deref(), Some("A cat on a keyboard"));
        assert_eq!(pr.banner_alt.as_deref(), Some("Mountains"));
        // Empty sets are allowed: they show nothing.
        let mut empty = p.clone();
        empty.insert("pronounSets".into(), Value::Array(vec![]));
        assert!(validate_record(&at_f, &empty).is_ok());
        // A link icon may be webp; a gif is refused.
        let icon_of = |mime: &str| {
            Value::Map(map(&[
                ("$type", t("blob")),
                ("ref", Value::Link(Cid::for_drisl(b"ico"))),
                ("mimeType", t(mime)),
                ("size", Value::Integer(10)),
            ]))
        };
        for (mime, ok) in [("image/webp", true), ("image/gif", false)] {
            let mut q = p.clone();
            q.insert(
                "links".into(),
                Value::Array(vec![link("https://example.com", None, Some(icon_of(mime)))]),
            );
            assert_eq!(validate_record(&at_f, &q).is_ok(), ok, "{mime}");
        }

        let too_many_links = Value::Array(
            (0..=MAX_PROFILE_LINKS)
                .map(|i| link(&format!("https://example.com/{i}"), None, None))
                .collect(),
        );
        let too_many_sets = Value::Array((0..=MAX_PRONOUN_SETS).map(|_| set(&["xe"])).collect());
        let pdf = Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_drisl(b"pdf"))),
            ("mimeType", t("application/pdf")),
            ("size", Value::Integer(10)),
        ]));
        for (k, v) in [
            (
                "links",
                Value::Array(vec![link("http://example.com", None, None)]),
            ),
            (
                "links",
                Value::Array(vec![link("javascript:alert(1)", None, None)]),
            ),
            (
                "links",
                Value::Array(vec![link(
                    "https://example.com",
                    Some(&"x".repeat(31)),
                    None,
                )]),
            ),
            (
                "links",
                Value::Array(vec![link("https://example.com", None, Some(pdf))]),
            ),
            ("links", Value::Array(vec![Value::Map(map(&[]))])),
            ("links", too_many_links),
            ("pronounSets", too_many_sets),
            ("pronounSets", Value::Array(vec![set(&[])])),
            ("pronounSets", Value::Array(vec![set(&[&"x".repeat(25)])])),
            ("avatarAlt", t("")),
            ("bannerAlt", t(&"x".repeat(2001))),
        ] {
            let mut bad = p.clone();
            bad.insert(k.into(), v.clone());
            assert!(validate_record(&at_f, &bad).is_err(), "{k}={v:?}");
        }
        // A hidden URI is refused in a link too.
        let mut leak = p.clone();
        leak.insert(
            "links".into(),
            Value::Array(vec![link(
                "https://example.com",
                Some(&at(GROUP, ALICE, POST, RKEY).to_string()),
                None,
            )]),
        );
        assert!(validate_record(&at_f, &leak).is_err());
    }

    #[test]
    fn pinned_posts_and_profile_labels() {
        let cid = Cid::for_drisl(b"post").to_string();
        let sref = |uri: &str| Value::Map(map(&[("uri", t(uri)), ("cid", t(&cid))]));
        let at_p = at(crate::PROFILE_SKEY, ALICE, PROFILE, "self");
        let profile = |pinned: Value| {
            map(&[
                ("$type", t(PROFILE)),
                ("pinnedPost", pinned),
                ("audiences", Value::Array(vec![])),
                (
                    "labels",
                    Value::Map(map(&[
                        ("$type", t("com.atproto.label.defs#selfLabels")),
                        (
                            "values",
                            Value::Array(vec![Value::Map(map(&[(
                                "val",
                                t("!no-unauthenticated"),
                            )]))]),
                        ),
                    ])),
                ),
                ("createdAt", t(NOW)),
            ])
        };
        let private = |author: &str, owner: &str, coll: &str| {
            SpaceRef::new(owner, crate::PRIVATE_SPACE_TYPE, "self")
                .unwrap()
                .record(author, coll, RKEY)
                .unwrap()
                .to_string()
        };
        let community_post = at(&community(), ALICE, POST, RKEY).to_string();
        // A public post (anyone's: the public alias of Alice's private post
        // is one too), Alice's hidden posts in her group, only-me and
        // community spaces, and her private post.
        for ok in [
            format!("at://{BOB}/app.bsky.feed.post/{RKEY}"),
            format!("at://{ALICE}/app.bsky.feed.post/{RKEY}"),
            at(GROUP, ALICE, POST, RKEY).to_string(),
            at("self", ALICE, POST, RKEY).to_string(),
            community_post,
            private(ALICE, ALICE, crate::BSKY_POST),
        ] {
            match validate_record(&at_p, &profile(sref(&ok))) {
                Ok(Some(Record::Profile(p))) => {
                    assert_eq!(p.pinned_post.unwrap().target, Target::parse(&ok).unwrap());
                    assert_eq!(p.labels, ["!no-unauthenticated"]);
                }
                other => panic!("{ok}: {other:?}"),
            }
        }
        // Someone else's hidden post, even in Alice's group; a post in
        // someone else's space; a hidden non-post; Bob's private post; a
        // reply by Bob in Alice's private space; a public non-post; a post
        // in a list space; not a strong ref.
        let bobs_space = SpaceRef::new(BOB, SPACE_TYPE, GROUP).unwrap();
        for bad in [
            sref(&at(GROUP, BOB, POST, RKEY).to_string()),
            sref(&bobs_space.record(ALICE, POST, RKEY).unwrap().to_string()),
            sref(&at(GROUP, ALICE, crate::LIKE, RKEY).to_string()),
            sref(&private(BOB, BOB, crate::BSKY_POST)),
            sref(&private(BOB, ALICE, crate::BSKY_POST)),
            sref(&private(ALICE, ALICE, crate::BSKY_LIKE)),
            sref(&format!("at://{BOB}/app.bsky.feed.like/{RKEY}")),
            sref(
                &SpaceRef::new(ALICE, crate::LIST_SPACE_TYPE, GROUP)
                    .unwrap()
                    .record(ALICE, POST, RKEY)
                    .unwrap()
                    .to_string(),
            ),
            t(&at(GROUP, ALICE, POST, RKEY).to_string()),
        ] {
            assert!(
                validate_record(&at_p, &profile(bad.clone())).is_err(),
                "{bad:?}"
            );
        }
        // The pinned URI is the only hidden one: another beside it refuses.
        let mut sneaky = sref(&at(GROUP, ALICE, POST, RKEY).to_string());
        if let Value::Map(m) = &mut sneaky {
            m.insert("note".into(), t(&at(OTHER, ALICE, POST, RKEY).to_string()));
        }
        assert!(validate_record(&at_p, &profile(sneaky)).is_err());
        // Malformed labels refuse.
        let mut bad_labels = profile(sref(&at(GROUP, ALICE, POST, RKEY).to_string()));
        bad_labels.insert("labels".into(), t("spam"));
        assert!(validate_record(&at_p, &bad_labels).is_err());
        // A legacy copy pins by the same rule.
        let mut legacy = profile(sref(&at(GROUP, ALICE, POST, RKEY).to_string()));
        legacy.remove("audiences");
        assert!(validate_record(&at(FOLLOWERS_SKEY, ALICE, PROFILE, "self"), &legacy).is_ok());
    }

    #[test]
    fn hidden_blocks_live_only_in_the_block_space() {
        let b = map(&[
            ("$type", t(crate::BSKY_BLOCK)),
            ("subject", t(BOB)),
            ("createdAt", t(NOW)),
        ]);
        let blocks =
            |author: &str, rkey: &str| at(crate::BLOCKS_SKEY, author, crate::BSKY_BLOCK, rkey);
        assert!(matches!(
            validate_record(&blocks(ALICE, RKEY), &b),
            Ok(Some(Record::Block(x))) if x.subject == BOB
        ));
        // Not someone else's in Alice's block space; not at self; not in
        // only-me, a group, followers or the profile space.
        for uri in [
            blocks(BOB, RKEY),
            blocks(ALICE, "self"),
            at("self", ALICE, crate::BSKY_BLOCK, RKEY),
            at(GROUP, ALICE, crate::BSKY_BLOCK, RKEY),
            at(FOLLOWERS_SKEY, ALICE, crate::BSKY_BLOCK, RKEY),
            at(crate::PROFILE_SKEY, ALICE, crate::BSKY_BLOCK, RKEY),
        ] {
            assert!(validate_record(&uri, &b).is_err(), "{uri}");
        }
        // The owner as subject, a non-DID, no createdAt, a hidden URI.
        for (k, v) in [
            ("subject", Some(t(ALICE))),
            ("subject", Some(t("bob"))),
            ("createdAt", None),
            ("note", Some(t(&at(GROUP, ALICE, POST, RKEY).to_string()))),
        ] {
            let mut bad = b.clone();
            match v {
                Some(v) => bad.insert(k.into(), v),
                None => bad.remove(k),
            };
            assert!(validate_record(&blocks(ALICE, RKEY), &bad).is_err(), "{k}");
        }
        // Nothing else of Umbrae's belongs in the block space.
        let post = map(&[("$type", t(POST)), ("text", t("hi")), ("createdAt", t(NOW))]);
        assert_eq!(
            validate_record(&at(crate::BLOCKS_SKEY, ALICE, POST, RKEY), &post),
            Err(Invalid("the block space holds only blocks"))
        );
        // The PDS's own records there are still the caller's.
        assert_eq!(
            validate_record(
                &at(
                    crate::BLOCKS_SKEY,
                    ALICE,
                    "com.atproto.space.policy",
                    "self"
                ),
                &map(&[])
            ),
            Ok(None)
        );
    }

    #[test]
    fn hidden_status_at_self_in_the_profile_space() {
        let thumb = Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_drisl(b"thumb"))),
            ("mimeType", t("image/jpeg")),
            ("size", Value::Integer(1000)),
        ]));
        let external = |uri: &str, thumb: Option<Value>| {
            let mut x = map(&[
                ("uri", t(uri)),
                ("title", t("live")),
                ("description", t("")),
            ]);
            if let Some(th) = thumb {
                x.insert("thumb".into(), th);
            }
            Value::Map(map(&[
                ("$type", t("app.bsky.embed.external")),
                ("external", Value::Map(x)),
            ]))
        };
        let s = |embed: Option<Value>| {
            let mut m = map(&[
                ("$type", t(crate::BSKY_STATUS)),
                ("status", t(crate::STATUS_LIVE)),
                ("durationMinutes", Value::Integer(60)),
                ("createdAt", t(NOW)),
            ]);
            if let Some(e) = embed {
                m.insert("embed".into(), e);
            }
            m
        };
        let here = at(crate::PROFILE_SKEY, ALICE, crate::BSKY_STATUS, "self");
        match validate_record(
            &here,
            &s(Some(external(
                "https://example.com/live",
                Some(thumb.clone()),
            ))),
        ) {
            Ok(Some(Record::Status(x))) => {
                assert_eq!(x.status, crate::STATUS_LIVE);
                assert_eq!(x.duration_minutes, Some(60));
                assert_eq!(x.external.as_deref(), Some("https://example.com/live"));
                assert_eq!(x.blobs().count(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert!(validate_record(&here, &s(None)).is_ok());
        // Only at self, by the owner, in the profile space.
        for uri in [
            at(crate::PROFILE_SKEY, ALICE, crate::BSKY_STATUS, RKEY),
            at(crate::PROFILE_SKEY, BOB, crate::BSKY_STATUS, "self"),
            at(FOLLOWERS_SKEY, ALICE, crate::BSKY_STATUS, "self"),
            at("self", ALICE, crate::BSKY_STATUS, "self"),
        ] {
            assert!(validate_record(&uri, &s(None)).is_err(), "{uri}");
        }
        // Images and record embeds, which the PDS takes; a non-https link;
        // a thumb that isn't an image; a hidden URI in the link.
        let images = Value::Map(map(&[
            ("$type", t("app.bsky.embed.images")),
            ("images", Value::Array(vec![])),
        ]));
        let record = Value::Map(map(&[
            ("$type", t("app.bsky.embed.record")),
            (
                "record",
                Value::Map(map(&[
                    ("uri", t(&format!("at://{ALICE}/app.bsky.feed.post/{RKEY}"))),
                    ("cid", t(&Cid::for_drisl(b"p").to_string())),
                ])),
            ),
        ]));
        let pdf = Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(Cid::for_drisl(b"pdf"))),
            ("mimeType", t("application/pdf")),
            ("size", Value::Integer(10)),
        ]));
        let leaky = format!("https://app.example/?u={}", at(GROUP, ALICE, POST, RKEY));
        for bad in [
            images,
            record,
            external("http://example.com/live", None),
            external("https://example.com/live", Some(pdf)),
            external(&leaky, None),
        ] {
            assert!(
                validate_record(&here, &s(Some(bad.clone()))).is_err(),
                "{bad:?}"
            );
        }
        // durationMinutes is positive; status and createdAt are required.
        for (k, v) in [
            ("durationMinutes", Some(Value::Integer(0))),
            ("durationMinutes", Some(t("60"))),
            ("status", None),
            ("createdAt", None),
        ] {
            let mut m = s(None);
            match v {
                Some(v) => m.insert(k.into(), v),
                None => m.remove(k),
            };
            assert!(validate_record(&here, &m).is_err(), "{k}");
        }
    }

    #[test]
    fn hidden_verifications_by_the_authority_of_an_audience_space() {
        let v = map(&[
            ("$type", t(crate::BSKY_VERIFICATION)),
            ("subject", t(BOB)),
            ("handle", t("bob.example.com")),
            ("displayName", t("Bob")),
            ("createdAt", t(NOW)),
        ]);
        // Groups, followers, the authority's community space, everyone.
        for skey in [GROUP, FOLLOWERS_SKEY, &community(), crate::EVERYONE_SKEY] {
            assert!(
                matches!(
                    validate_record(&at(skey, ALICE, crate::BSKY_VERIFICATION, RKEY), &v),
                    Ok(Some(Record::Verification(x))) if x.subject == BOB && x.handle == "bob.example.com"
                ),
                "{skey}"
            );
        }
        // Never only-me, the profile, the block space; never by a member;
        // never at self.
        for uri in [
            at("self", ALICE, crate::BSKY_VERIFICATION, RKEY),
            at(crate::PROFILE_SKEY, ALICE, crate::BSKY_VERIFICATION, RKEY),
            at(GROUP, BOB, crate::BSKY_VERIFICATION, RKEY),
            at(GROUP, ALICE, crate::BSKY_VERIFICATION, "self"),
        ] {
            assert!(validate_record(&uri, &v).is_err(), "{uri}");
        }
        // The authority as subject; a bad handle; a missing field; a hidden
        // URI.
        for (k, val) in [
            ("subject", Some(t(ALICE))),
            ("handle", Some(t("not a handle"))),
            ("handle", Some(t("localhost"))),
            ("handle", None),
            ("displayName", None),
            ("createdAt", None),
            ("note", Some(t(&at(GROUP, ALICE, POST, RKEY).to_string()))),
        ] {
            let mut bad = v.clone();
            match val {
                Some(x) => bad.insert(k.into(), x),
                None => bad.remove(k),
            };
            assert!(
                validate_record(&at(GROUP, ALICE, crate::BSKY_VERIFICATION, RKEY), &bad).is_err(),
                "{k}"
            );
        }
        for ok in ["a.b", "xn--b-ufa.example", "a-1.b2.example"] {
            assert!(is_handle(ok), "{ok}");
        }
        for bad in ["a", "-a.b", "a.1b", "a..b", "a_b.c"] {
            assert!(!is_handle(bad), "{bad}");
        }
    }

    #[test]
    fn hidden_follows_live_in_only_me() {
        let f = map(&[
            ("$type", t(FOLLOW)),
            ("subject", t(BOB)),
            ("createdAt", t(NOW)),
        ]);
        assert!(matches!(
            validate_record(&at("self", ALICE, FOLLOW, RKEY), &f),
            Ok(Some(Record::Follow(x))) if x.subject == BOB
        ));
        for uri in [
            at(GROUP, ALICE, FOLLOW, RKEY),
            at(FOLLOWERS_SKEY, ALICE, FOLLOW, RKEY),
            at("self", BOB, FOLLOW, RKEY),
            at("self", ALICE, FOLLOW, "self"),
        ] {
            assert!(validate_record(&uri, &f).is_err(), "{uri}");
        }
        let mut not_did = f.clone();
        not_did.insert("subject".into(), t("bob"));
        assert!(validate_record(&at("self", ALICE, FOLLOW, RKEY), &not_did).is_err());
        let mut via = f.clone();
        via.insert("via".into(), t(&at(GROUP, ALICE, POST, RKEY).to_string()));
        assert!(validate_record(&at("self", ALICE, FOLLOW, RKEY), &via).is_err());
        // via names a starter pack: a hidden one by its at:space URI, or a
        // public one; never a post, and never another hidden URI beside it.
        let cid = Cid::for_drisl(b"pack").to_string();
        let sref = |uri: &str| Value::Map(map(&[("uri", t(uri)), ("cid", t(&cid))]));
        let hidden_pack = at(GROUP, BOB, crate::STARTERPACK, RKEY).to_string();
        for ok in [
            hidden_pack.clone(),
            format!("at://{BOB}/app.bsky.graph.starterpack/{RKEY}"),
        ] {
            let mut m = f.clone();
            m.insert("via".into(), sref(&ok));
            assert!(
                matches!(
                    validate_record(&at("self", ALICE, FOLLOW, RKEY), &m),
                    Ok(Some(Record::Follow(x))) if x.subject == BOB
                ),
                "{ok}"
            );
        }
        for bad in [
            sref(&at(GROUP, ALICE, POST, RKEY).to_string()),
            sref(&format!("at://{BOB}/app.bsky.feed.post/{RKEY}")),
        ] {
            let mut m = f.clone();
            m.insert("via".into(), bad);
            assert!(validate_record(&at("self", ALICE, FOLLOW, RKEY), &m).is_err());
        }
        let mut sneaky = sref(&hidden_pack);
        if let Value::Map(x) = &mut sneaky {
            x.insert("note".into(), t(&at(OTHER, ALICE, POST, RKEY).to_string()));
        }
        let mut m = f.clone();
        m.insert("via".into(), sneaky);
        assert!(validate_record(&at("self", ALICE, FOLLOW, RKEY), &m).is_err());
    }

    #[test]
    fn threadgates() {
        let gate_at = at(GROUP, BOB, THREADGATE, RKEY);
        let post = at(GROUP, BOB, POST, RKEY).to_string();
        let reply = at(GROUP, ALICE, POST, "3mbaaaaaaaaa3").to_string();
        let g = |extra: &[(&str, Value)]| {
            let mut m = map(&[
                ("$type", t(THREADGATE)),
                ("post", t(&post)),
                ("createdAt", t(NOW)),
            ]);
            m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
            m
        };
        match validate_record(&gate_at, &g(&[])).unwrap().unwrap() {
            Record::Threadgate(x) => assert!(x.allow.is_none()),
            other => panic!("{other:?}"),
        }
        let rules = Value::Array(vec![
            rule(RULE_MENTION),
            rule(RULE_FOLLOWING),
            rule(RULE_FOLLOWER),
            Value::Map(map(&[("$type", t(RULE_LIST)), ("list", t(RKEY))])),
        ]);
        match validate_record(
            &gate_at,
            &g(&[("allow", rules), ("hiddenReplies", arr(&[reply.clone()]))]),
        )
        .unwrap()
        .unwrap()
        {
            Record::Threadgate(x) => {
                assert_eq!(x.allow.unwrap().len(), 4);
                assert_eq!(x.hidden_replies.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        // Empty allow: nobody.
        match validate_record(&gate_at, &g(&[("allow", Value::Array(vec![]))]))
            .unwrap()
            .unwrap()
        {
            Record::Threadgate(x) => assert_eq!(x.allow, Some(vec![])),
            other => panic!("{other:?}"),
        }
        // The post must be the gate author's, at the gate's key, in this space.
        for p in [
            at(GROUP, ALICE, POST, RKEY).to_string(),
            at(GROUP, BOB, POST, "3mbaaaaaaaaa3").to_string(),
            at(OTHER, BOB, POST, RKEY).to_string(),
            at(GROUP, BOB, crate::LIKE, RKEY).to_string(),
        ] {
            let mut m = g(&[]);
            m.insert("post".into(), t(&p));
            assert!(validate_record(&gate_at, &m).is_err(), "{p}");
        }
        assert!(validate_record(&at(GROUP, BOB, THREADGATE, "self"), &g(&[])).is_err());
        // Hidden replies only in this space; nothing hidden elsewhere.
        let elsewhere = at(OTHER, ALICE, POST, RKEY).to_string();
        assert!(validate_record(
            &gate_at,
            &g(&[("hiddenReplies", arr(&[elsewhere.clone()]))])
        )
        .is_err());
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        assert!(
            validate_record(&gate_at, &g(&[("hiddenReplies", arr(&[public.into()]))])).is_err()
        );
        let sneaky_rule = Value::Array(vec![Value::Map(map(&[
            ("$type", t(RULE_MENTION)),
            ("note", t(&elsewhere)),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("allow", sneaky_rule)])).is_err());
        assert!(validate_record(&gate_at, &g(&[("via", t(&elsewhere))])).is_err());
        // An unknown rule type keeps the gate and admits nobody: the known
        // rules beside it still apply (fail closed).
        let unknown = Value::Array(vec![
            rule("tools.umbrae.threadgate#other"),
            rule(RULE_MENTION),
        ]);
        match validate_record(&gate_at, &g(&[("allow", unknown)]))
            .unwrap()
            .unwrap()
        {
            Record::Threadgate(x) => assert_eq!(x.allow, Some(vec![ReplyRule::Mention])),
            other => panic!("{other:?}"),
        }
        let only_unknown = Value::Array(vec![rule("tools.umbrae.threadgate#other")]);
        match validate_record(&gate_at, &g(&[("allow", only_unknown)]))
            .unwrap()
            .unwrap()
        {
            Record::Threadgate(x) => assert_eq!(x.allow, Some(vec![])),
            other => panic!("{other:?}"),
        }
        // An unknown rule may still not name a hidden record elsewhere.
        let sneaky_unknown = Value::Array(vec![Value::Map(map(&[
            ("$type", t("tools.umbrae.threadgate#other")),
            ("note", t(&elsewhere)),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("allow", sneaky_unknown)])).is_err());
        // A rule without a type, and malformed list rules, refuse.
        let untyped = Value::Array(vec![Value::Map(map(&[("list", t(RKEY))]))]);
        assert!(validate_record(&gate_at, &g(&[("allow", untyped)])).is_err());
        let bad_list = Value::Array(vec![Value::Map(map(&[
            ("$type", t(RULE_LIST)),
            ("list", t(&elsewhere)),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("allow", bad_list)])).is_err());
        let not_tid = Value::Array(vec![Value::Map(map(&[
            ("$type", t(RULE_LIST)),
            ("list", t("mutes")),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("allow", not_tid)])).is_err());
        // At most five rules, in an array.
        let five = Value::Array(vec![rule(RULE_MENTION); 5]);
        assert!(validate_record(&gate_at, &g(&[("allow", five)])).is_ok());
        let six = Value::Array(vec![rule(RULE_MENTION); 6]);
        assert!(validate_record(&gate_at, &g(&[("allow", six)])).is_err());
        assert!(validate_record(&gate_at, &g(&[("allow", rule(RULE_MENTION))])).is_err());
        // Hidden replies are posts, at most 300, as on Bluesky.
        let like_here = at(GROUP, ALICE, crate::LIKE, "3mbaaaaaaaaa3").to_string();
        assert!(validate_record(&gate_at, &g(&[("hiddenReplies", arr(&[like_here]))])).is_err());
        let most = vec![reply.clone(); 300];
        assert!(validate_record(&gate_at, &g(&[("hiddenReplies", arr(&most))])).is_ok());
        let too_many = vec![reply.clone(); 301];
        assert!(validate_record(&gate_at, &g(&[("hiddenReplies", arr(&too_many))])).is_err());
        // A gate at `self` that names a post at `self` still refuses.
        let mut at_self = g(&[]);
        at_self.insert("post".into(), t(&at(GROUP, BOB, POST, "self").to_string()));
        assert!(validate_record(&at(GROUP, BOB, THREADGATE, "self"), &at_self).is_err());
    }

    #[test]
    fn postgates() {
        let gate_at = at(GROUP, BOB, POSTGATE, RKEY);
        let post = at(GROUP, BOB, POST, RKEY).to_string();
        let quote = at(GROUP, ALICE, POST, "3mbaaaaaaaaa3").to_string();
        let g = |extra: &[(&str, Value)]| {
            let mut m = map(&[
                ("$type", t(POSTGATE)),
                ("post", t(&post)),
                ("createdAt", t(NOW)),
            ]);
            m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
            m
        };
        match validate_record(
            &gate_at,
            &g(&[
                ("detachedEmbeddingUris", arr(&[quote.clone()])),
                ("embeddingRules", Value::Array(vec![rule(RULE_DISABLE)])),
            ]),
        )
        .unwrap()
        .unwrap()
        {
            Record::Postgate(x) => {
                assert!(x.disable_quotes);
                assert_eq!(x.detached_embedding_uris.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        match validate_record(&gate_at, &g(&[])).unwrap().unwrap() {
            Record::Postgate(x) => assert!(!x.disable_quotes),
            other => panic!("{other:?}"),
        }
        let elsewhere = at(OTHER, ALICE, POST, RKEY).to_string();
        assert!(validate_record(
            &gate_at,
            &g(&[("detachedEmbeddingUris", arr(&[elsewhere.clone()]))])
        )
        .is_err());
        // An unknown embedding rule disables nothing, and keeps the gate.
        let unknown = Value::Array(vec![rule("tools.umbrae.postgate#other")]);
        match validate_record(&gate_at, &g(&[("embeddingRules", unknown)]))
            .unwrap()
            .unwrap()
        {
            Record::Postgate(x) => assert!(!x.disable_quotes),
            other => panic!("{other:?}"),
        }
        let both = Value::Array(vec![
            rule("tools.umbrae.postgate#other"),
            rule(RULE_DISABLE),
        ]);
        match validate_record(&gate_at, &g(&[("embeddingRules", both)]))
            .unwrap()
            .unwrap()
        {
            Record::Postgate(x) => assert!(x.disable_quotes),
            other => panic!("{other:?}"),
        }
        let sneaky_unknown = Value::Array(vec![Value::Map(map(&[
            ("$type", t("tools.umbrae.postgate#other")),
            ("note", t(&elsewhere)),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("embeddingRules", sneaky_unknown)])).is_err());
        let sneaky = Value::Array(vec![Value::Map(map(&[
            ("$type", t(RULE_DISABLE)),
            ("note", t(&elsewhere)),
        ]))]);
        assert!(validate_record(&gate_at, &g(&[("embeddingRules", sneaky)])).is_err());
        let mut wrong = g(&[]);
        wrong.insert("post".into(), t(&at(GROUP, ALICE, POST, RKEY).to_string()));
        assert!(validate_record(&gate_at, &wrong).is_err());
        // Nothing beside `post` and `detachedEmbeddingUris` names a hidden
        // record: not a top-level field, nor one inside an unknown array.
        assert!(validate_record(&gate_at, &g(&[("via", t(&elsewhere))])).is_err());
        let prose = arr(&[format!("see {elsewhere}")]);
        assert!(validate_record(&gate_at, &g(&[("notes", prose)])).is_err());
        // Detached quotes are posts, at most 50.
        let like_here = at(GROUP, ALICE, crate::LIKE, "3mbaaaaaaaaa3").to_string();
        assert!(validate_record(
            &gate_at,
            &g(&[("detachedEmbeddingUris", arr(&[like_here]))])
        )
        .is_err());
        let most = vec![quote.clone(); 50];
        assert!(validate_record(&gate_at, &g(&[("detachedEmbeddingUris", arr(&most))])).is_ok());
        let too_many = vec![quote.clone(); 51];
        assert!(
            validate_record(&gate_at, &g(&[("detachedEmbeddingUris", arr(&too_many))])).is_err()
        );
        // At most five embedding rules; an empty list leaves quotes on.
        let six = Value::Array(vec![rule(RULE_DISABLE); 6]);
        assert!(validate_record(&gate_at, &g(&[("embeddingRules", six)])).is_err());
        match validate_record(&gate_at, &g(&[("embeddingRules", Value::Array(vec![]))]))
            .unwrap()
            .unwrap()
        {
            Record::Postgate(x) => assert!(!x.disable_quotes),
            other => panic!("{other:?}"),
        }
    }
}
