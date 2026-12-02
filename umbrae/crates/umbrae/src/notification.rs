//! `tools.umbrae.notification.*` for community and Umbrae spaces: who a
//! record notifies, and the live check.
//!
//! One surface at every app covers everything it serves: private spaces
//! ([`crate::private::notify_targets`] and
//! [`crate::private::notification_shown`], unchanged), the community spaces
//! it manages, and the group, followers, only-me and everyone spaces it
//! serves ([`crate::app::serves_space`]). For the last two families:
//! - **Roots are derived** ([`crate::app::derive_root`]): a `reply` goes to
//!   the parent's author and the derived root's author, so a false root on a
//!   held chain never notifies its author. At a broken chain (a parent never
//!   seen, a post refused by validation included) the derived root is the
//!   claimed one, as derivation says.
//! - **Shown only while the read would show the record** to the recipient
//!   now ([`record_notification_shown`]): a mention notifies only accounts
//!   that may read the space, a public author quoted in a group it isn't in
//!   gets nothing, and a removed member loses every notification from the
//!   space, read or not. The app adds its gates: a reply a gate refuses, or
//!   one `hiddenReplies` names, notifies nobody, and a quote its subject's
//!   postgate disables or detaches gives no `quote`
//!   ([`crate::app::PublicPostgate::detaches`] for a public subject).
//! - **One per record and recipient,** by
//!   [`NotifyReason::precedence`](crate::private::NotifyReason::precedence);
//!   nobody is notified of its own record. A notification is never a block
//!   notice: a block shows only as absence.

use crate::access::{can_view_record, SpaceState, ViewContext};
use crate::private::{mentions, NotifyReason, NotifyTarget};
use std::collections::BTreeMap;
use umbrae_core::drisl::Value;
use umbrae_core::uri::SpaceRecordUri;
use umbrae_lexicons::{validate_record, Record, Target, BSKY_POST};

type Map = BTreeMap<String, Value>;

fn author_of(t: &Target) -> &str {
    match t {
        Target::Hidden(u) => u.author(),
        Target::Public(p) => &p.did,
    }
}

/// Who a `tools.umbrae.post`, `like` or `repost` in a community or Umbrae
/// space notifies, and why, from the record and the post's derived root.
/// Nothing unless it validates (so a reply to a public post, refused by
/// validation, notifies nobody).
/// - a like or repost: the subject's author;
/// - a reply: the parent's author, and the author of `derived_root` when
///   that's someone else, never the root the record merely claims; with no
///   `derived_root` given, no root author is notified (fail closed);
/// - a quote of a hidden post, or of a public `app.bsky.feed.post`: its
///   author;
/// - mentions: each mentioned account.
///
/// One per recipient, `reply` over `quote` over `mention`, never the record's
/// own author. Each must still pass [`record_notification_shown`].
pub fn space_notify_targets(
    uri: &SpaceRecordUri,
    value: &Map,
    derived_root: Option<&str>,
) -> Vec<NotifyTarget> {
    let author = uri.author();
    let mut out: Vec<NotifyTarget> = Vec::new();
    let mut add = |reason: NotifyReason, subject: Option<Target>, to: &str| {
        if to != author && !out.iter().any(|t| t.recipient == to) {
            out.push(NotifyTarget {
                recipient: to.to_owned(),
                reason,
                reason_subject: subject,
            });
        }
    };
    match validate_record(uri, value) {
        Ok(Some(Record::Like(l))) => {
            let s = l.subject.target;
            let to = author_of(&s).to_owned();
            add(NotifyReason::Like, Some(s), &to);
        }
        Ok(Some(Record::Repost(r))) => {
            let s = r.subject.target;
            let to = author_of(&s).to_owned();
            add(NotifyReason::Repost, Some(s), &to);
        }
        Ok(Some(Record::Post(p))) => {
            if let Some(r) = &p.reply {
                let parent = r.parent.target.clone();
                let to = author_of(&parent).to_owned();
                add(NotifyReason::Reply, Some(parent), &to);
                if let Some(root) = derived_root.and_then(|d| SpaceRecordUri::parse(d).ok()) {
                    let to = root.author().to_owned();
                    add(NotifyReason::Reply, Some(Target::Hidden(root)), &to);
                }
            }
            if let Some(q) = &p.quote {
                let quotes = match &q.target {
                    Target::Hidden(_) => true,
                    Target::Public(pu) => pu.collection == BSKY_POST,
                };
                if quotes {
                    let to = author_of(&q.target).to_owned();
                    add(NotifyReason::Quote, Some(q.target.clone()), &to);
                }
            }
            for did in mentions(value) {
                add(NotifyReason::Mention, None, &did);
            }
        }
        _ => {}
    }
    out
}

/// Whether a record-based notification of `uri` shows to `recipient` now,
/// in a community or Umbrae space: it isn't the recipient's own record, the
/// recipient may see the record by its family's read rules
/// ([`can_view_record`]: it reads the space, the author is a current writer
/// and active, the record isn't taken down, no block runs either way), and
/// `subject_shown`: the recipient may see the subject acted on now (a public
/// subject always). The app adds its gates as the module says.
pub fn record_notification_shown(
    recipient: &str,
    uri: &SpaceRecordUri,
    state: &SpaceState,
    ctx: &impl ViewContext,
    subject_shown: bool,
) -> bool {
    recipient != uri.author() && subject_shown && can_view_record(Some(recipient), uri, state, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Members, Tri};
    use crate::app::derive_root;
    use crate::space::{everyone_space, group_policy, group_space, managed_policy};
    use umbrae_core::policy::MemberAccess;
    use umbrae_lexicons::{LIKE, POST};

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL: &str = "did:plc:carolcccccccccccccccccccc";
    const DAN: &str = "did:plc:danddddddddddddddddddddd";
    const GROUP_KEY: &str = "3mbbbbbbbbbb2";
    const NOW: &str = "2025-01-30T10:00:00Z";
    const CAROLS_PUBLIC: &str =
        "at://did:plc:carolcccccccccccccccccccc/app.bsky.feed.post/3mbaaaaaaaaa9";

    struct Open;
    impl ViewContext for Open {
        fn is_active(&self, _: &str) -> Tri {
            Tri::Yes
        }
        fn blocked(&self, _: &str, _: &str) -> Tri {
            Tri::No
        }
    }

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn sref(u: &str) -> Value {
        let cid = umbrae_core::Cid::for_drisl(b"x").to_string();
        Value::Map(BTreeMap::from([
            ("uri".to_owned(), t(u)),
            ("cid".to_owned(), t(&cid)),
        ]))
    }

    fn post(extra: &[(&str, Value)]) -> Map {
        let mut m = BTreeMap::from([
            ("$type".to_owned(), t(POST)),
            ("text".to_owned(), t("hi")),
            ("createdAt".to_owned(), t(NOW)),
        ]);
        m.extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
        m
    }

    fn reply(root: &str, parent: &str) -> (&'static str, Value) {
        (
            "reply",
            Value::Map(BTreeMap::from([
                ("root".to_owned(), sref(root)),
                ("parent".to_owned(), sref(parent)),
            ])),
        )
    }

    fn quote(u: &str) -> (&'static str, Value) {
        (
            "embed",
            Value::Map(BTreeMap::from([
                ("$type".to_owned(), t("app.bsky.embed.record")),
                ("record".to_owned(), sref(u)),
            ])),
        )
    }

    /// `facets` mentioning each of `dids`, in order.
    fn mention(dids: &[&str]) -> (&'static str, Value) {
        let facet = |did: &str| {
            let feature = Value::Map(BTreeMap::from([
                ("$type".to_owned(), t("app.bsky.richtext.facet#mention")),
                ("did".to_owned(), t(did)),
            ]));
            Value::Map(BTreeMap::from([
                (
                    "index".to_owned(),
                    Value::Map(BTreeMap::from([
                        ("byteStart".to_owned(), Value::Integer(0)),
                        ("byteEnd".to_owned(), Value::Integer(2)),
                    ])),
                ),
                ("features".to_owned(), Value::Array(vec![feature])),
            ]))
        };
        (
            "facets",
            Value::Array(dids.iter().map(|d| facet(d)).collect()),
        )
    }

    fn rw() -> MemberAccess {
        MemberAccess {
            read: true,
            write: true,
        }
    }

    /// Alice's group: Bob and Dan are members, Carol isn't.
    fn group() -> SpaceState {
        let mut s = SpaceState::new(
            group_space(ALICE, GROUP_KEY).unwrap(),
            Some(group_policy(None)),
        );
        let mut m = Members::default();
        m.insert(BOB, rw());
        m.insert(DAN, rw());
        s.members = m;
        s
    }

    fn reasons(ts: &[NotifyTarget]) -> Vec<(&str, NotifyReason)> {
        ts.iter()
            .map(|t| (t.recipient.as_str(), t.reason))
            .collect()
    }

    #[test]
    fn a_reply_notifies_the_parent_and_the_derived_root_never_a_false_one() {
        let g = group();
        let at = |a: &str, k: &str| g.space.record(a, POST, k).unwrap();
        let (p, r1, r2) = (
            at(ALICE, "3mbaaaaaaaaa2"),
            at(BOB, "3mbaaaaaaaaa3"),
            at(DAN, "3mbaaaaaaaaa4"),
        );
        // Dan replies to Bob's reply under Alice's post, naming Bob's reply
        // as a false root. The held chain derives Alice's post.
        let (r1s, ps) = (r1.to_string(), p.to_string());
        let derived = derive_root(&r2.to_string(), Some(r1s.as_str()), Some(ps.as_str()));
        let v = post(&[reply(&r1.to_string(), &r1.to_string())]);
        let ts = space_notify_targets(&r2, &v, Some(&derived));
        assert_eq!(
            reasons(&ts),
            [(BOB, NotifyReason::Reply), (ALICE, NotifyReason::Reply)]
        );
        assert_eq!(ts[1].reason_subject, Some(Target::Hidden(p.clone())));
        // No derived root given: only the parent's author.
        let ts = space_notify_targets(&r2, &v, None);
        assert_eq!(reasons(&ts), [(BOB, NotifyReason::Reply)]);
        // A reply naming its parent's author in a mention too: one, reply.
        let v = post(&[reply(&p.to_string(), &p.to_string()), mention(&[ALICE])]);
        let ts = space_notify_targets(&r1, &v, Some(&p.to_string()));
        assert_eq!(reasons(&ts), [(ALICE, NotifyReason::Reply)]);
        // Nobody is notified of its own record.
        let own = space_notify_targets(&p, &post(&[mention(&[ALICE])]), None);
        assert!(own.is_empty());
    }

    #[test]
    fn precedence_reply_quote_mention_subscribed_post() {
        let order = [
            NotifyReason::Reply,
            NotifyReason::Quote,
            NotifyReason::Mention,
            NotifyReason::SubscribedPost,
        ];
        for w in order.windows(2) {
            assert!(w[0].precedence() > w[1].precedence(), "{w:?}");
        }
        assert_eq!(NotifyReason::SubscribedPost.as_str(), "subscribed-post");
        for (r, s) in [
            (NotifyReason::JoinRequest, "join-request"),
            (NotifyReason::Invite, "invite"),
            (NotifyReason::JoinApproved, "join-approved"),
        ] {
            assert_eq!(r.as_str(), s);
        }
    }

    #[test]
    fn a_quote_of_a_public_post_never_reaches_a_non_member_author() {
        // Bob quotes Carol's public post in Alice's group. The target is
        // Carol, but she isn't a member: the live check shows her nothing.
        let g = group();
        let q = g.space.record(BOB, POST, "3mbaaaaaaaaa5").unwrap();
        let ts = space_notify_targets(&q, &post(&[quote(CAROLS_PUBLIC)]), None);
        assert_eq!(reasons(&ts), [(CAROL, NotifyReason::Quote)]);
        assert!(!record_notification_shown(CAROL, &q, &g, &Open, true));
        // Were she a member, she'd get it.
        let mut with = g.clone();
        with.members.insert(CAROL, rw());
        assert!(record_notification_shown(CAROL, &q, &with, &Open, true));
    }

    #[test]
    fn mentions_reach_only_readers_and_removal_takes_them_back() {
        let g = group();
        let m = g.space.record(BOB, POST, "3mbaaaaaaaaa6").unwrap();
        let v = post(&[mention(&[CAROL, DAN])]);
        let ts = space_notify_targets(&m, &v, None);
        assert_eq!(
            reasons(&ts),
            [(CAROL, NotifyReason::Mention), (DAN, NotifyReason::Mention)]
        );
        // Carol isn't a member: nothing. Dan is.
        assert!(!record_notification_shown(CAROL, &m, &g, &Open, true));
        assert!(record_notification_shown(DAN, &m, &g, &Open, true));
        // Dan removed, at the next sync: his notification is gone too.
        let mut without = g.clone();
        let mut members = Members::default();
        members.insert(BOB, rw());
        without.members = members;
        assert!(!record_notification_shown(DAN, &m, &without, &Open, true));
        // A like of a post the recipient no longer sees is hidden by
        // subject_shown, whatever the like.
        let like = g.space.record(BOB, LIKE, "3mbaaaaaaaaa7").unwrap();
        assert!(!record_notification_shown(DAN, &like, &g, &Open, false));
    }

    #[test]
    fn an_everyone_space_notifies_only_accounts_admitted_for_read() {
        // Alice's everyone space at its managing app: Bob admitted for read,
        // a labeler admitted for write alone, Carol not at all.
        let labeler = "did:plc:labelerlllllllllllllllll";
        let mut s = SpaceState::new(
            everyone_space(ALICE).unwrap(),
            Some(managed_policy("did:web:app.example#umbrae_app")),
        );
        let mut m = Members::default();
        m.insert(BOB, rw());
        m.insert(
            labeler,
            MemberAccess {
                read: false,
                write: true,
            },
        );
        s.members = m;
        let p = s.space.record(ALICE, POST, "3mbaaaaaaaab7").unwrap();
        let v = post(&[mention(&[BOB, CAROL, labeler])]);
        assert!(validate_record(&p, &v).is_ok());
        let ts = space_notify_targets(&p, &v, None);
        assert_eq!(ts.len(), 3);
        assert!(record_notification_shown(BOB, &p, &s, &Open, true));
        assert!(!record_notification_shown(CAROL, &p, &s, &Open, true));
        assert!(!record_notification_shown(labeler, &p, &s, &Open, true));
    }

    #[test]
    fn the_upgrade_drops_a_reply_to_a_public_post_and_rederives_below_it() {
        // Before 0.11.0: R1 in Alice's group replied to Carol's public P
        // (kept root P), and Dan's R2 replied to R1 (kept root P).
        let g = group();
        let r1 = g.space.record(BOB, POST, "3mbaaaaaaab22").unwrap();
        let r2 = g.space.record(DAN, POST, "3mbaaaaaaab23").unwrap();
        let r1_value = post(&[reply(CAROLS_PUBLIC, CAROLS_PUBLIC)]);
        let r2_value = post(&[reply(&r1.to_string(), &r1.to_string())]);
        // Re-validated, R1 is refused, so it counts as never seen, and its
        // kept root goes with it; R2 still validates.
        assert!(validate_record(&r1, &r1_value).is_err());
        assert!(validate_record(&r2, &r2_value).is_ok());
        // R2's kept root P is public: discarded. Re-derived with R1 never
        // seen, R2's root is R1, by its claim.
        let kept: Option<&str> = Some(CAROLS_PUBLIC);
        let kept = kept.filter(|k| !k.starts_with("at://"));
        let r1s = r1.to_string();
        let root = derive_root(&r2.to_string(), Some(r1s.as_str()), kept);
        assert_eq!(root, r1.to_string());
        // Carol is notified of nothing: R1 gives no targets, and R2 only
        // Bob, R1's author.
        assert!(space_notify_targets(&r1, &r1_value, Some(CAROLS_PUBLIC)).is_empty());
        let ts = space_notify_targets(&r2, &r2_value, Some(&root));
        assert_eq!(reasons(&ts), [(BOB, NotifyReason::Reply)]);
    }
}
