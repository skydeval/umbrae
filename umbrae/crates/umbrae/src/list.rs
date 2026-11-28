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
//! [`list_action`] doesn't decide visibility: apply only lists the viewer
//! may still see ([`crate::community::can_view_list_subscription`], or the
//! owner's own read).

use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{List, ListSubscription, Target, LIST_SPACE_TYPE};
pub use umbrae_lexicons::{ListAction, Purpose};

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
