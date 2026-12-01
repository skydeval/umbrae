//! Hidden lists and exemptions.
//!
//! - A **personal** list (`tools.umbrae.list`, TID key), its entries
//!   (`tools.umbrae.listitem`, naming the list by its record key) and
//!   exemptions (`tools.umbrae.exemption`) live in the owner's only-me
//!   space, written by the owner.
//! - A **shared** list is its own space (`tools.umbrae.listSpace`, TID
//!   key): the list record at `self`, entries with TID keys and no `list`
//!   field, all written by the authority. Subscribers are read-only members
//!   and the member list is unpublished, so no app serves these spaces:
//!   clients read them from the owner's PDS.
//! - Entries and exemptions name accounts by DID. Nothing names a hidden
//!   record, except an exemption's `kind.list`: a public
//!   `app.bsky.graph.list`, one of the owner's own personal lists, or a
//!   shared list's `self` record.
//! - A list is a mod list or a curate list ([`Purpose`]). Whoever applies a
//!   mod list chooses mute or block ([`ListAction`]) in their own
//!   `tools.umbrae.listSubscription`; `umbrae::list::list_action` resolves
//!   it.

use crate::labeler::{blob, BlobRef};
use crate::validate::{
    datetime, facets, in_reach, is_audience_space, mentions_space_uri, self_labels, string,
    strong_ref, Invalid, PublicUri, StrongRef, Target,
};
use crate::{
    is_community_skey, FEED, FEED_GENERATOR, LIST, LISTITEM, LIST_SPACE_TYPE, SELF_RKEY, SPACE_TYPE,
};
use std::collections::BTreeMap;
use umbrae_core::drisl::Value;
use umbrae_core::uri::{is_space_uri, is_valid_did, is_valid_tid, SpaceRecordUri};

type Map = BTreeMap<String, Value>;

pub const EXEMPTION_LABEL: &str = "tools.umbrae.exemption#label";
pub const EXEMPTION_LABELER: &str = "tools.umbrae.exemption#labeler";
pub const EXEMPTION_LIST: &str = "tools.umbrae.exemption#list";
const PUBLIC_LIST: &str = "app.bsky.graph.list";

/// What a list is for. New lists are `Mod`, `Curate` or `Reference`; `Block` and `Mute`
/// are legacy: mod lists whose default action is that value, kept on edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Purpose {
    /// Legacy: a mod list that blocks by default.
    Block,
    /// Legacy: a mod list that mutes by default.
    Mute,
    Curate,
    /// A moderation list: whoever applies it chooses mute or block.
    Mod,
    /// A list of actors used only for reference, such as within a starter
    /// pack. Never applied as moderation, never read as a feed.
    Reference,
}

impl Purpose {
    /// Whether this is a moderation list, legacy or not.
    pub fn is_mod(self) -> bool {
        matches!(self, Purpose::Mod | Purpose::Block | Purpose::Mute)
    }

    /// A legacy list's default action: `Block` or `Mute` for those, `None`
    /// for `Mod` and `Curate`.
    pub fn legacy_default(self) -> Option<ListAction> {
        match self {
            Purpose::Block => Some(ListAction::Block),
            Purpose::Mute => Some(ListAction::Mute),
            _ => None,
        }
    }
}

/// How a mod list applies to whoever applies it. `Block` is the stronger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListAction {
    Mute,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    pub purpose: Purpose,
    pub name: String,
    pub description: Option<String>,
    /// The list's picture: png, jpeg or webp, at most 1 MB. Readable only
    /// where the list lives, through that space's `getBlob`.
    pub avatar: Option<BlobRef>,
    pub created_at: String,
}

/// One account on a list. `list` is the personal list's record key; a
/// shared list's entries have none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItem {
    pub subject: String,
    pub list: Option<String>,
    pub created_at: String,
}

/// The list an exemption names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListRef {
    Public(PublicUri),
    Hidden(SpaceRecordUri),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExemptionKind {
    /// Ignore one label value from one labeler on the subject.
    Label { labeler: String, val: String },
    /// Ignore every label from one labeler on the subject.
    Labeler { labeler: String },
    /// Don't apply one mod list to the subject.
    List(ListRef),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exemption {
    pub subject: String,
    pub kind: ExemptionKind,
    pub created_at: String,
}

/// A record from a shared list space.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListRecord {
    List(List),
    Item(ListItem),
}

/// Validate a record synced from a shared list space, given its full URI.
///
/// `Ok(None)` for a collection that isn't Umbrae's (the PDS's published
/// policy record).
pub fn validate_list_record(
    uri: &SpaceRecordUri,
    value: &Map,
) -> Result<Option<ListRecord>, Invalid> {
    let space = uri.space();
    if space.space_type() != LIST_SPACE_TYPE || !is_valid_tid(space.skey()) {
        return Err(Invalid("not a tools.umbrae.listSpace space"));
    }
    let collection = uri.collection();
    if collection.starts_with("tools.umbrae.") && collection != LIST && collection != LISTITEM {
        return Err(Invalid("only lists and list items belong in a list space"));
    }
    if collection != LIST && collection != LISTITEM {
        return Ok(None);
    }
    if uri.author() != space.authority() {
        return Err(Invalid("only the list owner's records count"));
    }
    type_matches(value, collection)?;
    if collection == LIST {
        if uri.rkey() != SELF_RKEY {
            return Err(Invalid("a shared list's record sits at rkey self"));
        }
        return Ok(Some(ListRecord::List(list(value)?)));
    }
    if !is_valid_tid(uri.rkey()) {
        return Err(Invalid("record key must be a TID"));
    }
    if value.contains_key("list") {
        return Err(Invalid("a shared list's entries name no list"));
    }
    Ok(Some(ListRecord::Item(listitem(value, false)?)))
}

fn type_matches(m: &Map, collection: &str) -> Result<(), Invalid> {
    match m.get("$type") {
        Some(Value::Text(t)) if t == collection => Ok(()),
        _ => Err(Invalid("$type must match the collection")),
    }
}

pub(crate) fn list(m: &Map) -> Result<List, Invalid> {
    no_hidden(m)?;
    let purpose = match m.get("purpose") {
        Some(Value::Text(t)) => match t.as_str() {
            "mod" => Purpose::Mod,
            "curate" => Purpose::Curate,
            "block" => Purpose::Block,
            "mute" => Purpose::Mute,
            "reference" => Purpose::Reference,
            _ => {
                return Err(Invalid(
                    "list purpose must be mod, curate or reference (or legacy block or mute)",
                ))
            }
        },
        _ => return Err(Invalid("list purpose is required")),
    };
    // As upstream; checked, not returned (`List` is exhaustive).
    facets(m.get("descriptionFacets"))?;
    self_labels(m.get("labels"))?;
    Ok(List {
        purpose,
        name: string(m, "name", 1, 640, 64)?.ok_or(Invalid("name is required"))?,
        description: string(m, "description", 0, 3000, 300)?,
        avatar: blob(m.get("avatar"))?,
        created_at: datetime(m, "createdAt")?,
    })
}

/// A hidden starter pack: by an audience space's authority, at a TID.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Starterpack {
    pub name: String,
    pub description: Option<String>,
    /// The TID key of a `tools.umbrae.list` in the same repo and space. Its
    /// purpose must be `reference` or `curate`; readers check, since
    /// validation sees only the key.
    pub list: String,
    /// Up to 3: `tools.umbrae.feedGenerator` records in the pack's own
    /// space, or in a community, generators or `tools.umbrae.feed` records
    /// in any space of the same community.
    pub feeds: Vec<StrongRef>,
    pub created_at: String,
}

/// A request to be left out of a hidden reference list's presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListOptOut {
    /// A `tools.umbrae.list`: in this record's own space, or in a
    /// community, in any space of the same community.
    pub subject: StrongRef,
    pub created_at: String,
}

pub(crate) fn starterpack(m: &Map, uri: &SpaceRecordUri) -> Result<Starterpack, Invalid> {
    let space = uri.space();
    if !is_audience_space(space) || uri.author() != space.authority() {
        return Err(Invalid(
            "a starter pack is by the authority of a group, followers, community or everyone space",
        ));
    }
    if !is_valid_tid(uri.rkey()) {
        return Err(Invalid("record key must be a TID"));
    }
    let feeds = match m.get("feeds") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.len() <= 3 => a
            .iter()
            .map(|f| {
                let r = strong_ref(Some(f))?;
                let community = is_community_skey(space.skey());
                match &r.target {
                    Target::Hidden(u)
                        if in_reach(space, u.space())
                            && (u.collection() == FEED_GENERATOR
                                || (community && u.collection() == FEED)) =>
                    {
                        Ok(r)
                    }
                    _ => Err(Invalid(
                        "a starter pack's feeds are generators in its own space, or feeds of its community",
                    )),
                }
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(Invalid("feeds must be an array of at most 3")),
    };
    let mut rest = m.clone();
    if let Some(Value::Array(a)) = rest.get_mut("feeds") {
        for f in a.iter_mut() {
            if let Value::Map(f) = f {
                f.remove("uri");
            }
        }
    }
    no_hidden(&rest)?;
    facets(m.get("descriptionFacets"))?;
    let list = match m.get("list") {
        Some(Value::Text(k)) if is_valid_tid(k) => k.clone(),
        _ => return Err(Invalid("a starter pack names its list by TID key")),
    };
    Ok(Starterpack {
        name: string(m, "name", 1, 500, 50)?.ok_or(Invalid("a starter pack needs a name"))?,
        description: string(m, "description", 0, 3000, 300)?,
        list,
        feeds,
        created_at: datetime(m, "createdAt")?,
    })
}

pub(crate) fn list_opt_out(m: &Map, uri: &SpaceRecordUri) -> Result<ListOptOut, Invalid> {
    let space = uri.space();
    if !is_audience_space(space) || !is_valid_tid(uri.rkey()) {
        return Err(Invalid(
            "an opt-out lives at a TID in a group, followers, community or everyone space",
        ));
    }
    // In a community everyone writes only into their own space.
    if is_community_skey(space.skey()) && uri.author() != space.authority() {
        return Err(Invalid(
            "in a community, an opt-out is in the opter's own space",
        ));
    }
    let subject = strong_ref(m.get("subject"))?;
    match &subject.target {
        Target::Hidden(u) if in_reach(space, u.space()) && u.collection() == LIST => {}
        _ => {
            return Err(Invalid(
                "an opt-out names a list in its own space, or in its community",
            ))
        }
    }
    let mut rest = m.clone();
    if let Some(Value::Map(s)) = rest.get_mut("subject") {
        s.remove("uri");
    }
    no_hidden(&rest)?;
    Ok(ListOptOut {
        subject,
        created_at: datetime(m, "createdAt")?,
    })
}

/// A subscription's `action`, when present: `mute` or `block`.
pub(crate) fn list_action(v: Option<&Value>) -> Result<Option<ListAction>, Invalid> {
    match v {
        None => Ok(None),
        Some(Value::Text(t)) if t == "mute" => Ok(Some(ListAction::Mute)),
        Some(Value::Text(t)) if t == "block" => Ok(Some(ListAction::Block)),
        _ => Err(Invalid("a subscription's action must be mute or block")),
    }
}

/// Whether `u` is a shared list's record: `self` in a list space with a
/// TID key, by its authority.
pub(crate) fn is_shared_list(u: &SpaceRecordUri) -> bool {
    let sp = u.space();
    sp.space_type() == LIST_SPACE_TYPE
        && is_valid_tid(sp.skey())
        && u.author() == sp.authority()
        && u.collection() == LIST
        && u.rkey() == SELF_RKEY
}

/// `personal`: in only-me, where `list` is required.
pub(crate) fn listitem(m: &Map, personal: bool) -> Result<ListItem, Invalid> {
    no_hidden(m)?;
    let list = match m.get("list") {
        None if !personal => None,
        Some(Value::Text(k)) if personal && is_valid_tid(k) => Some(k.clone()),
        _ => return Err(Invalid("a personal list item names its list's TID key")),
    };
    Ok(ListItem {
        subject: did(m, "subject")?,
        list,
        created_at: datetime(m, "createdAt")?,
    })
}

/// `owner`: the only-me space's authority.
pub(crate) fn exemption(m: &Map, owner: &str) -> Result<Exemption, Invalid> {
    let kind = match m.get("kind") {
        Some(Value::Map(k)) => k,
        _ => return Err(Invalid("exemption kind must be an object")),
    };
    let mut rest = m.clone();
    if let Some(Value::Map(k)) = rest.get_mut("kind") {
        if matches!(k.get("$type"), Some(Value::Text(t)) if t == EXEMPTION_LIST) {
            k.remove("list");
        }
    }
    no_hidden(&rest)?;
    let kind = match kind.get("$type") {
        Some(Value::Text(t)) if t == EXEMPTION_LABEL => ExemptionKind::Label {
            labeler: did(kind, "labeler")?,
            val: string(kind, "val", 1, 128, 128)?.ok_or(Invalid("label val is required"))?,
        },
        Some(Value::Text(t)) if t == EXEMPTION_LABELER => ExemptionKind::Labeler {
            labeler: did(kind, "labeler")?,
        },
        Some(Value::Text(t)) if t == EXEMPTION_LIST => {
            ExemptionKind::List(list_ref(kind.get("list"), owner)?)
        }
        _ => return Err(Invalid("unknown exemption kind")),
    };
    Ok(Exemption {
        subject: did(m, "subject")?,
        kind,
        created_at: datetime(m, "createdAt")?,
    })
}

fn list_ref(v: Option<&Value>, owner: &str) -> Result<ListRef, Invalid> {
    let s = match v {
        Some(Value::Text(s)) => s,
        _ => return Err(Invalid("an exemption's list must be a URI")),
    };
    if !is_space_uri(s) {
        return match PublicUri::parse(s) {
            Some(u) if u.collection == PUBLIC_LIST => Ok(ListRef::Public(u)),
            _ => Err(Invalid("a public list must be an app.bsky.graph.list")),
        };
    }
    let u = SpaceRecordUri::parse(s).map_err(|_| Invalid("malformed space record URI"))?;
    let sp = u.space();
    let personal = sp.space_type() == SPACE_TYPE
        && sp.skey() == SELF_RKEY
        && sp.authority() == owner
        && u.author() == owner
        && is_valid_tid(u.rkey());
    if (u.collection() == LIST && personal) || is_shared_list(&u) {
        Ok(ListRef::Hidden(u))
    } else {
        Err(Invalid(
            "a hidden list must be the owner's own or a shared list",
        ))
    }
}

fn no_hidden(m: &Map) -> Result<(), Invalid> {
    if mentions_space_uri(&Value::Map(m.clone())) {
        Err(Invalid("this record may not name a hidden record"))
    } else {
        Ok(())
    }
}

fn did(m: &Map, key: &str) -> Result<String, Invalid> {
    match m.get(key) {
        Some(Value::Text(d)) if is_valid_did(d) => Ok(d.clone()),
        _ => Err(Invalid("expected a DID")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{validate_record, Record, EXEMPTION, POST};
    use umbrae_core::uri::SpaceRef;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const LABELER: &str = "did:plc:labelerlllllllllllllllll";
    const SKEY: &str = "3mbbbbbbbbbb2";
    const RKEY: &str = "3mbaaaaaaaaa2";
    const NOW: &str = "2025-01-19T10:00:00Z";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn map(pairs: &[(&str, Value)]) -> Map {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn only_me(author: &str, collection: &str, rkey: &str) -> SpaceRecordUri {
        SpaceRef::new(ALICE, SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(author, collection, rkey)
            .unwrap()
    }

    fn shared(author: &str, collection: &str, rkey: &str) -> SpaceRecordUri {
        SpaceRef::new(ALICE, LIST_SPACE_TYPE, SKEY)
            .unwrap()
            .record(author, collection, rkey)
            .unwrap()
    }

    fn a_list(purpose: &str) -> Map {
        map(&[
            ("$type", t(LIST)),
            ("purpose", t(purpose)),
            ("name", t("spam")),
            ("createdAt", t(NOW)),
        ])
    }

    fn item(list: Option<&str>) -> Map {
        let mut m = map(&[
            ("$type", t(LISTITEM)),
            ("subject", t(BOB)),
            ("createdAt", t(NOW)),
        ]);
        if let Some(l) = list {
            m.insert("list".into(), t(l));
        }
        m
    }

    fn exempt(kind: Map) -> Map {
        map(&[
            ("$type", t(EXEMPTION)),
            ("subject", t(BOB)),
            ("kind", Value::Map(kind)),
            ("createdAt", t(NOW)),
        ])
    }

    fn list_kind(uri: &str) -> Map {
        map(&[("$type", t(EXEMPTION_LIST)), ("list", t(uri))])
    }

    fn img(mime: &str, size: i64) -> Value {
        Value::Map(map(&[
            ("$type", t("blob")),
            ("ref", Value::Link(umbrae_core::cid::Cid::for_drisl(b"img"))),
            ("mimeType", t(mime)),
            ("size", Value::Integer(size)),
        ]))
    }

    #[test]
    fn purposes_mod_curate_and_legacy() {
        let at = only_me(ALICE, LIST, RKEY);
        let purpose = |p: &str| match validate_record(&at, &a_list(p)) {
            Ok(Some(Record::List(l))) => Some(l.purpose),
            _ => None,
        };
        assert_eq!(purpose("mod"), Some(Purpose::Mod));
        assert_eq!(purpose("curate"), Some(Purpose::Curate));
        // Legacy values read as mod lists with their default.
        assert_eq!(purpose("block"), Some(Purpose::Block));
        assert_eq!(purpose("mute"), Some(Purpose::Mute));
        for (p, is_mod, default) in [
            (Purpose::Mod, true, None),
            (Purpose::Curate, false, None),
            (Purpose::Block, true, Some(ListAction::Block)),
            (Purpose::Mute, true, Some(ListAction::Mute)),
        ] {
            assert_eq!(p.is_mod(), is_mod, "{p:?}");
            assert_eq!(p.legacy_default(), default, "{p:?}");
        }
        for bad in ["moderation", "Mod", ""] {
            assert_eq!(purpose(bad), None, "{bad:?}");
        }
        assert!(ListAction::Block > ListAction::Mute);
    }

    #[test]
    fn list_avatars() {
        let with = |avatar: Value| {
            let mut l = a_list("mod");
            l.insert("avatar".into(), avatar);
            l
        };
        let personal = only_me(ALICE, LIST, RKEY);
        let at_self = shared(ALICE, LIST, "self");
        for mime in ["image/png", "image/jpeg", "image/webp"] {
            assert!(matches!(
                validate_record(&personal, &with(img(mime, 1_000_000))),
                Ok(Some(Record::List(List { avatar: Some(a), .. }))) if a.mime_type == mime && a.size == 1_000_000
            ));
            assert!(matches!(
                validate_list_record(&at_self, &with(img(mime, 10))),
                Ok(Some(ListRecord::List(List {
                    avatar: Some(_),
                    ..
                })))
            ));
        }
        for bad in [
            img("image/gif", 10),
            img("image/svg+xml", 10),
            img("image/webp", 1_000_001),
            t("not a blob"),
        ] {
            assert!(validate_record(&personal, &with(bad.clone())).is_err());
            assert!(validate_list_record(&at_self, &with(bad)).is_err());
        }
        assert!(matches!(
            validate_record(&personal, &a_list("mod")),
            Ok(Some(Record::List(List { avatar: None, .. })))
        ));
    }

    #[test]
    fn reference_lists() {
        match validate_record(&only_me(ALICE, LIST, RKEY), &a_list("reference")) {
            Ok(Some(Record::List(l))) => {
                assert_eq!(l.purpose, Purpose::Reference);
                assert!(!l.purpose.is_mod() && l.purpose.legacy_default().is_none());
            }
            other => panic!("{other:?}"),
        }
        assert!(validate_list_record(&shared(ALICE, LIST, "self"), &a_list("reference")).is_ok());
    }

    fn group_at(author: &str, collection: &str, rkey: &str) -> SpaceRecordUri {
        SpaceRef::new(ALICE, SPACE_TYPE, SKEY)
            .unwrap()
            .record(author, collection, rkey)
            .unwrap()
    }

    fn sref_of(uri: &SpaceRecordUri) -> Value {
        Value::Map(map(&[
            ("uri", t(&uri.to_string())),
            (
                "cid",
                t(&umbrae_core::cid::Cid::for_drisl(b"x").to_string()),
            ),
        ]))
    }

    fn community_skey_of(key: &str) -> String {
        crate::community_skey(
            &crate::CommunityRef::new("did:web:app.example#umbrae_app", key).unwrap(),
        )
    }

    #[test]
    fn starter_packs() {
        let generator = group_at(ALICE, crate::FEED_GENERATOR, "3mbaaaaaaaaa4");
        let pack = |feeds: Vec<Value>| {
            map(&[
                ("$type", t(crate::STARTERPACK)),
                ("name", t("Artists")),
                ("list", t(RKEY)),
                ("feeds", Value::Array(feeds)),
                ("createdAt", t(NOW)),
            ])
        };
        let at = group_at(ALICE, crate::STARTERPACK, "3mbaaaaaaaaa5");
        match validate_record(&at, &pack(vec![sref_of(&generator)])) {
            Ok(Some(Record::Starterpack(p))) => {
                assert_eq!(p.list, RKEY);
                assert_eq!(p.feeds.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        // By the authority only; never in only-me or a list space.
        for uri in [
            group_at(BOB, crate::STARTERPACK, "3mbaaaaaaaaa5"),
            only_me(ALICE, crate::STARTERPACK, "3mbaaaaaaaaa5"),
            group_at(ALICE, crate::STARTERPACK, "self"),
        ] {
            assert!(validate_record(&uri, &pack(vec![])).is_err(), "{uri}");
        }
        assert!(
            validate_list_record(&shared(ALICE, crate::STARTERPACK, RKEY), &pack(vec![])).is_err()
        );
        // Feeds: generators in the pack's space, at most 3; not a feed
        // outside a community, not another group's generator, not a post.
        let elsewhere = SpaceRef::new(ALICE, SPACE_TYPE, "3mbbbbbbbbbb3")
            .unwrap()
            .record(ALICE, crate::FEED_GENERATOR, RKEY)
            .unwrap();
        for bad in [
            vec![sref_of(&generator); 4],
            vec![sref_of(&group_at(ALICE, crate::FEED, RKEY))],
            vec![sref_of(&elsewhere)],
            vec![sref_of(&group_at(ALICE, POST, RKEY))],
        ] {
            assert!(validate_record(&at, &pack(bad)).is_err());
        }
        // In a community, a feed of the community in another member's
        // space, and a generator there, both do.
        let art = community_skey_of("art");
        let bobs = |coll: &str| {
            SpaceRef::new(BOB, SPACE_TYPE, &art)
                .unwrap()
                .record(BOB, coll, RKEY)
                .unwrap()
        };
        let c_at = SpaceRef::new(ALICE, SPACE_TYPE, &art)
            .unwrap()
            .record(ALICE, crate::STARTERPACK, "3mbaaaaaaaaa5")
            .unwrap();
        assert!(validate_record(
            &c_at,
            &pack(vec![
                sref_of(&bobs(crate::FEED)),
                sref_of(&bobs(crate::FEED_GENERATOR))
            ])
        )
        .is_ok());
        // The list is a TID key, not a URI; nothing else is hidden.
        let mut by_uri = pack(vec![]);
        by_uri.insert("list".into(), t(&group_at(ALICE, LIST, RKEY).to_string()));
        assert!(validate_record(&at, &by_uri).is_err());
        let mut leak = pack(vec![]);
        leak.insert(
            "description".into(),
            t(&group_at(ALICE, LIST, RKEY).to_string()),
        );
        assert!(validate_record(&at, &leak).is_err());
        let mut long = pack(vec![]);
        long.insert("name".into(), t(&"a".repeat(51)));
        assert!(validate_record(&at, &long).is_err());
    }

    #[test]
    fn opt_outs() {
        let list = group_at(ALICE, LIST, RKEY);
        let opt = |subject: &SpaceRecordUri| {
            map(&[
                ("$type", t(crate::LIST_OPT_OUT)),
                ("subject", sref_of(subject)),
                ("createdAt", t(NOW)),
            ])
        };
        // A member opts out in the list's own space, in their own repo.
        assert!(matches!(
            validate_record(&group_at(BOB, crate::LIST_OPT_OUT, "3mbaaaaaaaaa6"), &opt(&list)),
            Ok(Some(Record::ListOptOut(o))) if o.subject.target.hidden() == Some(&list)
        ));
        // Not a list in another space; not a post; not in only-me; not at
        // self.
        let other = SpaceRef::new(ALICE, SPACE_TYPE, "3mbbbbbbbbbb3")
            .unwrap()
            .record(ALICE, LIST, RKEY)
            .unwrap();
        let here = group_at(BOB, crate::LIST_OPT_OUT, "3mbaaaaaaaaa6");
        assert!(validate_record(&here, &opt(&other)).is_err());
        assert!(validate_record(&here, &opt(&group_at(ALICE, POST, RKEY))).is_err());
        assert!(validate_record(&only_me(ALICE, crate::LIST_OPT_OUT, RKEY), &opt(&list)).is_err());
        assert!(validate_record(&group_at(BOB, crate::LIST_OPT_OUT, "self"), &opt(&list)).is_err());
        // In a community: in the opter's own space, naming a list in any
        // member's space for it.
        let art = community_skey_of("art");
        let alices_list = SpaceRef::new(ALICE, SPACE_TYPE, &art)
            .unwrap()
            .record(ALICE, LIST, RKEY)
            .unwrap();
        let in_bobs = SpaceRef::new(BOB, SPACE_TYPE, &art)
            .unwrap()
            .record(BOB, crate::LIST_OPT_OUT, "3mbaaaaaaaaa6")
            .unwrap();
        assert!(validate_record(&in_bobs, &opt(&alices_list)).is_ok());
        let bob_in_alices = SpaceRef::new(ALICE, SPACE_TYPE, &art)
            .unwrap()
            .record(BOB, crate::LIST_OPT_OUT, "3mbaaaaaaaaa6")
            .unwrap();
        assert!(validate_record(&bob_in_alices, &opt(&alices_list)).is_err());
        // Nothing else names a hidden record.
        let mut leak = opt(&list);
        leak.insert("note".into(), t(&other.to_string()));
        assert!(validate_record(&here, &leak).is_err());
    }

    #[test]
    fn description_facets_and_self_labels() {
        let labels = |vals: &[&str]| {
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
        };
        let facet = Value::Map(map(&[
            (
                "index",
                Value::Map(map(&[
                    ("byteStart", Value::Integer(0)),
                    ("byteEnd", Value::Integer(4)),
                ])),
            ),
            (
                "features",
                Value::Array(vec![Value::Map(map(&[
                    ("$type", t("app.bsky.richtext.facet#tag")),
                    ("tag", t("spam")),
                ]))]),
            ),
        ]));
        let with = |extra: &[(&str, Value)]| {
            let mut l = a_list("mod");
            l.insert("description".into(), t("#spam accounts"));
            l.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
            l
        };
        let good = with(&[
            ("descriptionFacets", Value::Array(vec![facet.clone()])),
            ("labels", labels(&["spam"])),
        ]);
        assert!(matches!(
            validate_record(&only_me(ALICE, LIST, RKEY), &good),
            Ok(Some(Record::List(_)))
        ));
        assert!(matches!(
            validate_list_record(&shared(ALICE, LIST, "self"), &good),
            Ok(Some(ListRecord::List(_)))
        ));
        for bad in [
            with(&[("descriptionFacets", facet.clone())]),
            with(&[("descriptionFacets", Value::Array(vec![t("x")]))]),
            with(&[("labels", labels(&["x"; 11]))]),
            with(&[("labels", t("spam"))]),
            // A facet linking a hidden record is a hidden URI in the list.
            with(&[(
                "descriptionFacets",
                Value::Array(vec![Value::Map(map(&[(
                    "features",
                    Value::Array(vec![Value::Map(map(&[
                        ("$type", t("app.bsky.richtext.facet#link")),
                        ("uri", t(&shared(ALICE, LIST, "self").to_string())),
                    ]))]),
                )]))]),
            )]),
        ] {
            assert!(
                validate_record(&only_me(ALICE, LIST, RKEY), &bad).is_err(),
                "{bad:?}"
            );
            assert!(validate_list_record(&shared(ALICE, LIST, "self"), &bad).is_err());
        }
    }

    #[test]
    fn personal_lists_live_in_only_me() {
        for p in ["mod", "curate", "block", "mute"] {
            assert!(matches!(
                validate_record(&only_me(ALICE, LIST, RKEY), &a_list(p)),
                Ok(Some(Record::List(_)))
            ));
        }
        assert!(validate_record(&only_me(ALICE, LIST, RKEY), &a_list("other")).is_err());
        assert!(matches!(
            validate_record(&only_me(ALICE, LISTITEM, RKEY), &item(Some(RKEY))),
            Ok(Some(Record::ListItem(i))) if i.list.as_deref() == Some(RKEY)
        ));
        // A personal item must name its list by TID.
        assert!(validate_record(&only_me(ALICE, LISTITEM, RKEY), &item(None)).is_err());
        assert!(validate_record(&only_me(ALICE, LISTITEM, RKEY), &item(Some("self"))).is_err());
        // A list may also live in an audience space (its audience is the
        // space's), by the owner or a member writing to their own repo.
        let group = SpaceRef::new(ALICE, SPACE_TYPE, SKEY).unwrap();
        for author in [ALICE, BOB] {
            let uri = group.record(author, LIST, RKEY).unwrap();
            assert!(validate_record(&uri, &a_list("mute")).is_ok(), "{uri}");
        }
        // Not in someone else's only-me, not at a non-TID key.
        assert!(validate_record(&only_me(BOB, LIST, RKEY), &a_list("mute")).is_err());
        assert!(validate_record(&only_me(ALICE, LIST, "self"), &a_list("mute")).is_err());
    }

    #[test]
    fn shared_list_spaces() {
        assert!(matches!(
            validate_list_record(&shared(ALICE, LIST, "self"), &a_list("curate")),
            Ok(Some(ListRecord::List(_)))
        ));
        assert!(matches!(
            validate_list_record(&shared(ALICE, LISTITEM, RKEY), &item(None)),
            Ok(Some(ListRecord::Item(_)))
        ));
        // A shared item names no list; the list sits at self.
        assert!(validate_list_record(&shared(ALICE, LISTITEM, RKEY), &item(Some(RKEY))).is_err());
        assert!(validate_list_record(&shared(ALICE, LIST, RKEY), &a_list("mute")).is_err());
        // Only the owner's records count.
        assert!(validate_list_record(&shared(BOB, LISTITEM, RKEY), &item(None)).is_err());
        // No other Umbrae records; the PDS's own are left to the caller.
        assert!(validate_list_record(&shared(ALICE, POST, RKEY), &map(&[])).is_err());
        assert_eq!(
            validate_list_record(
                &shared(ALICE, "com.atproto.memberspace.policy", "self"),
                &map(&[])
            ),
            Ok(None)
        );
        // Not a list space, or a list space at a non-TID key.
        assert!(validate_list_record(&only_me(ALICE, LIST, RKEY), &a_list("mute")).is_err());
        let at_self = SpaceRef::new(ALICE, LIST_SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(ALICE, LIST, SELF_RKEY)
            .unwrap();
        assert!(validate_list_record(&at_self, &a_list("mute")).is_err());
        // Items need a TID key, and $type must match the collection.
        assert!(validate_list_record(&shared(ALICE, LISTITEM, SELF_RKEY), &item(None)).is_err());
        let mut wrong_type = item(None);
        wrong_type.insert("$type".into(), t(LIST));
        assert!(validate_list_record(&shared(ALICE, LISTITEM, RKEY), &wrong_type).is_err());
    }

    #[test]
    fn lists_and_items_name_no_hidden_record() {
        let hidden = shared(ALICE, LIST, "self").to_string();
        let mut l = a_list("mute");
        l.insert("description".into(), t(&format!("see {hidden}")));
        assert!(validate_list_record(&shared(ALICE, LIST, "self"), &l).is_err());
        let mut i = item(None);
        i.insert("via".into(), t(&hidden));
        assert!(validate_list_record(&shared(ALICE, LISTITEM, RKEY), &i).is_err());
        let mut i = item(None);
        i.insert("subject".into(), t(&hidden));
        assert!(validate_list_record(&shared(ALICE, LISTITEM, RKEY), &i).is_err());
    }

    #[test]
    fn exemptions() {
        let at = only_me(ALICE, EXEMPTION, RKEY);
        let label = map(&[
            ("$type", t(EXEMPTION_LABEL)),
            ("labeler", t(LABELER)),
            ("val", t("rude")),
        ]);
        assert!(matches!(
            validate_record(&at, &exempt(label)),
            Ok(Some(Record::Exemption(Exemption {
                kind: ExemptionKind::Label { .. },
                ..
            })))
        ));
        let labeler = map(&[("$type", t(EXEMPTION_LABELER)), ("labeler", t(LABELER))]);
        assert!(validate_record(&at, &exempt(labeler)).is_ok());
        let not_did = map(&[("$type", t(EXEMPTION_LABELER)), ("labeler", t("bob"))]);
        assert!(validate_record(&at, &exempt(not_did)).is_err());
        let unknown = map(&[("$type", t("tools.umbrae.exemption#other"))]);
        assert!(validate_record(&at, &exempt(unknown)).is_err());

        // Lists: a public list, the owner's own, or a shared list's self.
        let public = "at://did:plc:carolcccccccccccccccccccc/app.bsky.graph.list/3mbaaaaaaaaa5";
        let own = only_me(ALICE, LIST, RKEY).to_string();
        let subscribed = SpaceRef::new(BOB, LIST_SPACE_TYPE, SKEY)
            .unwrap()
            .record(BOB, LIST, "self")
            .unwrap()
            .to_string();
        for ok in [public, own.as_str(), subscribed.as_str()] {
            assert!(validate_record(&at, &exempt(list_kind(ok))).is_ok(), "{ok}");
        }
        let public_post = "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa5";
        let bobs_only_me = SpaceRef::new(BOB, SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(BOB, LIST, RKEY)
            .unwrap()
            .to_string();
        let a_post = only_me(ALICE, POST, RKEY).to_string();
        let not_self = SpaceRef::new(BOB, LIST_SPACE_TYPE, SKEY)
            .unwrap()
            .record(BOB, LIST, RKEY)
            .unwrap()
            .to_string();
        let not_owners = SpaceRef::new(BOB, LIST_SPACE_TYPE, SKEY)
            .unwrap()
            .record(ALICE, LIST, "self")
            .unwrap()
            .to_string();
        // Each of these breaks exactly one rule of a personal or shared ref.
        let by_bob = SpaceRef::new(ALICE, SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(BOB, LIST, RKEY)
            .unwrap()
            .to_string();
        let in_bobs = SpaceRef::new(BOB, SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(ALICE, LIST, RKEY)
            .unwrap()
            .to_string();
        let in_group = SpaceRef::new(ALICE, SPACE_TYPE, SKEY)
            .unwrap()
            .record(ALICE, LIST, RKEY)
            .unwrap()
            .to_string();
        let own_at_self = only_me(ALICE, LIST, SELF_RKEY).to_string();
        let shared_at_self = SpaceRef::new(BOB, LIST_SPACE_TYPE, SELF_RKEY)
            .unwrap()
            .record(BOB, LIST, SELF_RKEY)
            .unwrap()
            .to_string();
        for bad in [
            public_post,
            &bobs_only_me,
            &a_post,
            &not_self,
            &not_owners,
            &by_bob,
            &in_bobs,
            &in_group,
            &own_at_self,
            &shared_at_self,
        ] {
            assert!(
                validate_record(&at, &exempt(list_kind(bad))).is_err(),
                "{bad}"
            );
        }
        // Only kind.list may name a hidden record, and only in a #list.
        let mut sneaky = exempt(list_kind(&own));
        sneaky.insert("via".into(), t(&subscribed));
        assert!(validate_record(&at, &sneaky).is_err());
        let mut k = list_kind(&own);
        k.insert("note".into(), t(&subscribed));
        assert!(validate_record(&at, &exempt(k)).is_err());
        let label_with_list = map(&[
            ("$type", t(EXEMPTION_LABEL)),
            ("labeler", t(LABELER)),
            ("val", t("rude")),
            ("list", t(&own)),
        ]);
        assert!(validate_record(&at, &exempt(label_with_list)).is_err());
        // Only in the owner's only-me.
        assert!(
            validate_record(&only_me(BOB, EXEMPTION, RKEY), &exempt(list_kind(public))).is_err()
        );
    }
}
