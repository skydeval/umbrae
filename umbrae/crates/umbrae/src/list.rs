//! Applying a mod list: whoever applies it chooses mute or block.
//!
//! - **The action lives with the use:** in the viewer's own
//!   `tools.umbrae.listSubscription`, in their only-me space. The owner
//!   applies their own list the same way, so a list nobody subscribes to
//!   applies to nobody.
//! - **Matching** is by the list's URI; a subscription's CID is ignored,
//!   because every edit to the list changes it.
//! - **Legacy `block` and `mute` lists** apply their default to their owner,
//!   and to a member of their list space, without a subscription, as
//!   before. A subscription, once written, rules.
//!
//! - **A public `app.bsky.graph.list`** may be subscribed to the same way;
//!   [`public_list_action`] resolves it from the purpose the client reads
//!   off the public list.
//! - **Client-side only:** serving apps don't read subscriptions. A
//!   `block` subscription hides the list's accounts from the subscriber;
//!   it isn't a hidden block, which is the native `app.bsky.graph.block`
//!   in the owner's block space.
//!
//! [`list_action`] doesn't decide visibility: apply only lists the viewer
//! may still see ([`crate::community::can_view_list_subscription`], or the
//! owner's own read).

use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{
    List, ListItem, ListOptOut, ListSubscription, PublicUri, Starterpack, Target, LIST,
    LIST_SPACE_TYPE,
};
pub use umbrae_lexicons::{ListAction, Purpose};

/// The accounts a hidden starter pack shows `viewer`, in the list's order,
/// or `None` when it shows none:
/// - the pack at `pack_uri` names, by key, the list at `list_uri`, in the
///   same repo and space, whose purpose is `reference` or `curate`;
/// - the viewer may see the list (`may_see_list`, the reader's
///   `can_view_record` for it);
/// - `entries` are the list's items, from the same repo and space; those
///   naming another list are skipped;
/// - for a reference list, an opt-out (`tools.umbrae.listOptOut`) leaves
///   its author out, but only from an account that is on the list and may
///   see it.
///
/// Showing the pack itself is `can_view_record` on `pack_uri`. "Follow
/// all" writes ordinary follows and grants no membership of anything; a
/// public follow made from a hidden pack carries no `via`.
#[allow(clippy::too_many_arguments)]
pub fn starterpack_accounts<'a>(
    viewer: Option<&str>,
    pack_uri: &SpaceRecordUri,
    pack: &Starterpack,
    list_uri: &SpaceRecordUri,
    list: &List,
    entries: impl IntoIterator<Item = &'a ListItem>,
    opt_outs: impl IntoIterator<Item = (&'a SpaceRecordUri, &'a ListOptOut)>,
    may_see_list: impl Fn(&str) -> bool,
) -> Option<Vec<String>> {
    let named = list_uri.space() == pack_uri.space()
        && list_uri.author() == pack_uri.author()
        && list_uri.collection() == LIST
        && list_uri.rkey() == pack.list;
    let usable = matches!(list.purpose, Purpose::Reference | Purpose::Curate);
    if !named || !usable || !viewer.is_some_and(&may_see_list) {
        return None;
    }
    let mut accounts: Vec<String> = Vec::new();
    for e in entries {
        if e.list.as_deref() == Some(list_uri.rkey()) && !accounts.contains(&e.subject) {
            accounts.push(e.subject.clone());
        }
    }
    if list.purpose == Purpose::Reference {
        let out: Vec<String> = opt_outs
            .into_iter()
            .filter(|(_, o)| matches!(&o.subject.target, Target::Hidden(u) if u == list_uri))
            .map(|(u, _)| u.author().to_owned())
            .filter(|a| accounts.contains(a) && may_see_list(a))
            .collect();
        accounts.retain(|a| !out.contains(a));
    }
    Some(accounts)
}

/// A public list's moderation purpose, `app.bsky.graph.defs#modlist`.
pub const PUBLIC_MODLIST: &str = "app.bsky.graph.defs#modlist";

/// How `viewer` applies the public `app.bsky.graph.list` at `list_uri`,
/// whose `purpose` the client read from the public list itself, given the
/// viewer's own subscriptions (those naming another list are skipped).
///
/// - **`#modlist`:** the strongest `action` among the viewer's
///   subscriptions to it (`Block` over `Mute`); `None` if none has one.
/// - **`#curatelist`, `#referencelist` or any other purpose:** `None`.
///
/// Like every subscription, it applies in the viewer's own client only:
/// serving apps don't read subscriptions, so a `block` hides the list's
/// accounts from the viewer, and never the viewer from them.
pub fn public_list_action<'a>(
    viewer: &str,
    list_uri: &PublicUri,
    purpose: &str,
    subscriptions: impl IntoIterator<Item = &'a ListSubscription>,
) -> Option<ListAction> {
    // The subscriptions are the viewer's own; the viewer needs nothing more.
    let _ = viewer;
    if purpose != PUBLIC_MODLIST {
        return None;
    }
    subscriptions
        .into_iter()
        .filter(|s| matches!(&s.list.target, Target::Public(p) if p == list_uri))
        .filter_map(|s| s.action)
        .max()
}

/// How `viewer` applies `list`, the record at `list_uri`, given the
/// viewer's own subscriptions (every one in their only-me; those naming
/// another list are skipped). `list_space_member`: the viewer is a member
/// of the list's list space, which only matters for a legacy list there.
///
/// - **curate:** `None`.
/// - **mod:** the strongest `action` among the viewer's subscriptions to
///   it (`Block` over `Mute`); `None` if none has one.
/// - **legacy `block` or `mute`:** each subscription counts as its `action`,
///   or the default without one, and the strongest applies. With no
///   subscription, the owner (the list record's author) and a list-space
///   member apply the default; anyone else, `None`.
pub fn list_action<'a>(
    viewer: &str,
    list_uri: &SpaceRecordUri,
    list: &List,
    subscriptions: impl IntoIterator<Item = &'a ListSubscription>,
    list_space_member: bool,
) -> Option<ListAction> {
    if !list.purpose.is_mod() {
        return None;
    }
    let default = list.purpose.legacy_default();
    let mut any = false;
    let mut strongest = None;
    for s in subscriptions {
        if !matches!(&s.list.target, Target::Hidden(u) if u == list_uri) {
            continue;
        }
        any = true;
        strongest = strongest.max(s.action.or(default));
    }
    if any {
        return strongest;
    }
    let implicit = viewer == list_uri.author()
        || (list_space_member && list_uri.space().space_type() == LIST_SPACE_TYPE);
    default.filter(|_| implicit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{group_space, list_space, only_me_space};
    use std::collections::BTreeMap;
    use umbrae_core::cid::Cid;
    use umbrae_core::drisl::Value;
    use umbrae_lexicons::{
        validate_list_record, validate_record, ListRecord, Record, LIST, LIST_SUBSCRIPTION,
        SELF_RKEY,
    };

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const SKEY: &str = "3mbbbbbbbbbb2";
    const RKEY: &str = "3mbaaaaaaaaa2";
    const NOW: &str = "2026-11-28T10:00:00Z";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn map(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect()
    }

    fn list_value(purpose: &str) -> BTreeMap<String, Value> {
        map(&[
            ("$type", t(LIST)),
            ("purpose", t(purpose)),
            ("name", t("spam")),
            ("createdAt", t(NOW)),
        ])
    }

    /// Alice's list in her group.
    fn group_list(purpose: &str) -> (SpaceRecordUri, List) {
        let uri = group_space(ALICE, SKEY)
            .unwrap()
            .record(ALICE, LIST, RKEY)
            .unwrap();
        match validate_record(&uri, &list_value(purpose)) {
            Ok(Some(Record::List(l))) => (uri, l),
            other => panic!("{other:?}"),
        }
    }

    /// Alice's shared list, at self in her list space.
    fn shared_list(purpose: &str) -> (SpaceRecordUri, List) {
        let uri = list_space(ALICE, SKEY)
            .unwrap()
            .record(ALICE, LIST, SELF_RKEY)
            .unwrap();
        match validate_list_record(&uri, &list_value(purpose)) {
            Ok(Some(ListRecord::List(l))) => (uri, l),
            other => panic!("{other:?}"),
        }
    }

    /// `who`'s subscription to `list`, with a CID that isn't the list's.
    fn sub(who: &str, list: &SpaceRecordUri, action: Option<&str>) -> ListSubscription {
        let mut m = map(&[
            ("$type", t(LIST_SUBSCRIPTION)),
            (
                "list",
                Value::Map(map(&[
                    ("uri", t(&list.to_string())),
                    ("cid", t(&Cid::for_drisl(b"an older version").to_string())),
                ])),
            ),
            ("createdAt", t(NOW)),
        ]);
        if let Some(a) = action {
            m.insert("action".into(), t(a));
        }
        let uri = only_me_space(who)
            .unwrap()
            .record(who, LIST_SUBSCRIPTION, RKEY)
            .unwrap();
        match validate_record(&uri, &m) {
            Ok(Some(Record::ListSubscription(s))) => s,
            other => panic!("{other:?}"),
        }
    }

    use ListAction::{Block, Mute};

    /// `who`'s subscription to the public list at `list`.
    fn public_sub(who: &str, list: &str, action: Option<&str>) -> ListSubscription {
        let mut m = map(&[
            ("$type", t(LIST_SUBSCRIPTION)),
            (
                "list",
                Value::Map(map(&[
                    ("uri", t(list)),
                    ("cid", t(&Cid::for_drisl(b"an older version").to_string())),
                ])),
            ),
            ("createdAt", t(NOW)),
        ]);
        if let Some(a) = action {
            m.insert("action".into(), t(a));
        }
        let uri = only_me_space(who)
            .unwrap()
            .record(who, LIST_SUBSCRIPTION, RKEY)
            .unwrap();
        match validate_record(&uri, &m) {
            Ok(Some(Record::ListSubscription(s))) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn public_mod_lists_apply_with_the_strongest_action() {
        let list = format!("at://{CAROL}/app.bsky.graph.list/{RKEY}");
        let other = format!("at://{CAROL}/app.bsky.graph.list/3mbaaaaaaaaa3");
        let lu = PublicUri::parse(&list).unwrap();
        let (m, b, bare) = (
            public_sub(BOB, &list, Some("mute")),
            public_sub(BOB, &list, Some("block")),
            public_sub(BOB, &list, None),
        );
        let elsewhere = public_sub(BOB, &other, Some("block"));
        assert_eq!(
            public_list_action(BOB, &lu, PUBLIC_MODLIST, [&m]),
            Some(Mute)
        );
        assert_eq!(
            public_list_action(BOB, &lu, PUBLIC_MODLIST, [&m, &b]),
            Some(Block)
        );
        assert_eq!(public_list_action(BOB, &lu, PUBLIC_MODLIST, [&bare]), None);
        assert_eq!(
            public_list_action(BOB, &lu, PUBLIC_MODLIST, [&elsewhere]),
            None
        );
        assert_eq!(public_list_action(BOB, &lu, PUBLIC_MODLIST, []), None);
        // Curate and reference lists, or anything else: nothing.
        for purpose in [
            "app.bsky.graph.defs#curatelist",
            "app.bsky.graph.defs#referencelist",
            "mod",
            "",
        ] {
            assert_eq!(
                public_list_action(BOB, &lu, purpose, [&b]),
                None,
                "{purpose}"
            );
        }
        // A hidden subscription doesn't count for a public list.
        let (huri, _) = group_list("mod");
        let hidden = sub(BOB, &huri, Some("block"));
        assert_eq!(
            public_list_action(BOB, &lu, PUBLIC_MODLIST, [&hidden]),
            None
        );
    }

    #[test]
    fn starter_packs_show_the_list_without_those_who_opted_out() {
        const DAVE: &str = "did:plc:davedddddddddddddddddddddd";
        let group = group_space(ALICE, SKEY).unwrap();
        let parse =
            |uri: &SpaceRecordUri, m: &BTreeMap<String, Value>| match validate_record(uri, m) {
                Ok(Some(r)) => r,
                other => panic!("{uri}: {other:?}"),
            };
        let list_uri = group.record(ALICE, LIST, RKEY).unwrap();
        let list_of = |purpose: &str| match parse(&list_uri, &list_value(purpose)) {
            Record::List(l) => l,
            other => panic!("{other:?}"),
        };
        let pack_uri = group
            .record(ALICE, umbrae_lexicons::STARTERPACK, "3mbaaaaaaaaa5")
            .unwrap();
        let pack = match parse(
            &pack_uri,
            &map(&[
                ("$type", t(umbrae_lexicons::STARTERPACK)),
                ("name", t("Artists")),
                ("list", t(RKEY)),
                ("createdAt", t(NOW)),
            ]),
        ) {
            Record::Starterpack(p) => *p,
            other => panic!("{other:?}"),
        };
        let item = |subject: &str, k: &str| {
            let uri = group.record(ALICE, umbrae_lexicons::LISTITEM, k).unwrap();
            match parse(
                &uri,
                &map(&[
                    ("$type", t(umbrae_lexicons::LISTITEM)),
                    ("subject", t(subject)),
                    ("list", t(RKEY)),
                    ("createdAt", t(NOW)),
                ]),
            ) {
                Record::ListItem(i) => i,
                other => panic!("{other:?}"),
            }
        };
        let items = [
            item(BOB, "3mbaaaaaaaab2"),
            item(CAROL, "3mbaaaaaaaab3"),
            item(DAVE, "3mbaaaaaaaab4"),
        ];
        let opt = |who: &str| {
            let uri = group
                .record(who, umbrae_lexicons::LIST_OPT_OUT, "3mbaaaaaaaac2")
                .unwrap();
            let v = map(&[
                ("$type", t(umbrae_lexicons::LIST_OPT_OUT)),
                (
                    "subject",
                    Value::Map(map(&[
                        ("uri", t(&list_uri.to_string())),
                        ("cid", t(&Cid::for_drisl(b"l").to_string())),
                    ])),
                ),
                ("createdAt", t(NOW)),
            ]);
            match parse(&uri, &v) {
                Record::ListOptOut(o) => (uri, o),
                other => panic!("{other:?}"),
            }
        };
        // Bob and Dave opt out; Dave can't see the list, so his doesn't
        // count. A stranger's opt-out, off the list, counts for nothing.
        let opts = [
            opt(BOB),
            opt(DAVE),
            opt("did:plc:strangerssssssssssssssssss"),
        ];
        let sees = |d: &str| d != DAVE;
        let reference = list_of("reference");
        let shown = |l: &List, viewer: Option<&str>| {
            starterpack_accounts(
                viewer,
                &pack_uri,
                &pack,
                &list_uri,
                l,
                items.iter(),
                opts.iter().map(|(u, o)| (u, o)),
                sees,
            )
        };
        assert_eq!(
            shown(&reference, Some(CAROL)),
            Some(vec![CAROL.to_owned(), DAVE.to_owned()])
        );
        // A curate list: opt-outs don't apply.
        assert_eq!(
            shown(&list_of("curate"), Some(CAROL)).map(|a| a.len()),
            Some(3)
        );
        // A mod list, or a viewer who can't see the list: nothing.
        assert_eq!(shown(&list_of("mod"), Some(CAROL)), None);
        assert_eq!(shown(&reference, Some(DAVE)), None);
        assert_eq!(shown(&reference, None), None);
        // A list the pack doesn't name: nothing.
        let other = group.record(ALICE, LIST, "3mbaaaaaaaaa9").unwrap();
        assert_eq!(
            starterpack_accounts(
                Some(CAROL),
                &pack_uri,
                &pack,
                &other,
                &reference,
                items.iter(),
                [],
                sees
            ),
            None
        );
    }

    #[test]
    fn curate_lists_apply_nothing() {
        let (uri, l) = group_list("curate");
        let s = sub(BOB, &uri, Some("block"));
        assert_eq!(list_action(BOB, &uri, &l, [&s], false), None);
        assert_eq!(list_action(ALICE, &uri, &l, [], false), None);
    }

    #[test]
    fn a_mod_list_applies_with_the_subscriptions_action() {
        let (uri, l) = group_list("mod");
        // Nobody subscribed: nobody, the owner included.
        assert_eq!(list_action(ALICE, &uri, &l, [], false), None);
        assert_eq!(list_action(BOB, &uri, &l, [], false), None);
        // The owner's own subscription, like anyone's.
        let own = sub(ALICE, &uri, Some("block"));
        assert_eq!(list_action(ALICE, &uri, &l, [&own], false), Some(Block));
        let m = sub(BOB, &uri, Some("mute"));
        assert_eq!(list_action(BOB, &uri, &l, [&m], false), Some(Mute));
        // No action: nothing.
        let bare = sub(BOB, &uri, None);
        assert_eq!(list_action(BOB, &uri, &l, [&bare], false), None);
        // The strongest of several; a bare one adds nothing.
        let b = sub(BOB, &uri, Some("block"));
        assert_eq!(list_action(BOB, &uri, &l, [&m, &b], false), Some(Block));
        assert_eq!(list_action(BOB, &uri, &l, [&bare, &m], false), Some(Mute));
        // A subscription to another list doesn't count.
        let other = group_space(ALICE, SKEY)
            .unwrap()
            .record(ALICE, LIST, "3mbaaaaaaaaa3")
            .unwrap();
        let elsewhere = sub(BOB, &other, Some("block"));
        assert_eq!(list_action(BOB, &uri, &l, [&elsewhere], false), None);
        // A shared mod list: membership alone applies nothing.
        let (suri, sl) = shared_list("mod");
        assert_eq!(list_action(BOB, &suri, &sl, [], true), None);
        let s = sub(BOB, &suri, Some("mute"));
        assert_eq!(list_action(BOB, &suri, &sl, [&s], true), Some(Mute));
    }

    #[test]
    fn legacy_lists_keep_their_default() {
        for (purpose, default) in [("block", Block), ("mute", Mute)] {
            let (uri, l) = group_list(purpose);
            // The owner, with no subscription, applies the default; Bob,
            // a group member without one, applies nothing.
            assert_eq!(list_action(ALICE, &uri, &l, [], false), Some(default));
            assert_eq!(list_action(BOB, &uri, &l, [], false), None);
            // A subscription without an action takes the default.
            let bare = sub(BOB, &uri, None);
            assert_eq!(list_action(BOB, &uri, &l, [&bare], false), Some(default));
            // Once the owner writes one, it rules.
            let mute = sub(ALICE, &uri, Some("mute"));
            assert_eq!(list_action(ALICE, &uri, &l, [&mute], false), Some(Mute));
            let block = sub(ALICE, &uri, Some("block"));
            assert_eq!(list_action(ALICE, &uri, &l, [&block], false), Some(Block));
            // list_space_member means nothing outside a list space.
            assert_eq!(list_action(BOB, &uri, &l, [], true), None);

            // A shared legacy list: a member applies the default, as under
            // 0.9.1; a non-member nothing; a member's subscription rules.
            let (suri, sl) = shared_list(purpose);
            assert_eq!(list_action(BOB, &suri, &sl, [], true), Some(default));
            assert_eq!(list_action(CAROL, &suri, &sl, [], false), None);
            assert_eq!(list_action(ALICE, &suri, &sl, [], false), Some(default));
            let m = sub(BOB, &suri, Some("mute"));
            assert_eq!(list_action(BOB, &suri, &sl, [&m], true), Some(Mute));
        }
    }
}
