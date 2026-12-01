//! `tools.umbrae.notificationPrefs`: the owner's notification choices, one
//! record at `self` in its only-me space.
//!
//! Only the space's authority writes it, and only there. `newPosts` keeps
//! its raw string: `off`, `groups` and `all` are known, and anything else
//! means off to a reader that doesn't know it (`umbrae::notify`). Unknown
//! fields pass, and nothing refuses a hidden URI in it, so later fields
//! (per-group or per-community exceptions) don't make older readers drop
//! the record.

use crate::validate::{datetime, is_datetime, Invalid};
use crate::{SELF_RKEY, SPACE_TYPE};
use std::collections::BTreeMap;
use umbrae_core::drisl::Value;
use umbrae_core::uri::SpaceRecordUri;

type Map = BTreeMap<String, Value>;

/// `newPosts`' longest accepted value, in bytes.
const MAX_NEW_POSTS: usize = 64;

/// The owner's notification choices.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotificationPrefs {
    /// `newPosts` as written; `None` when absent. Read it with
    /// `umbrae::notify::NewPosts`, which maps an unknown value to off.
    pub new_posts: Option<String>,
    pub created_at: String,
    pub updated_at: Option<String>,
}

/// Check a `tools.umbrae.notificationPrefs` record: the authority's own, at
/// `self`, in its only-me space.
pub(crate) fn notification_prefs(
    value: &Map,
    uri: &SpaceRecordUri,
) -> Result<NotificationPrefs, Invalid> {
    let space = uri.space();
    if space.space_type() != SPACE_TYPE
        || space.skey() != SELF_RKEY
        || uri.author() != space.authority()
        || uri.rkey() != SELF_RKEY
    {
        return Err(Invalid(
            "notification preferences live at self in their owner's only-me space",
        ));
    }
    let new_posts = match value.get("newPosts") {
        None => None,
        Some(Value::Text(t)) if t.len() <= MAX_NEW_POSTS => Some(t.clone()),
        Some(_) => return Err(Invalid("newPosts must be a string of at most 64 bytes")),
    };
    let updated_at = match value.get("updatedAt") {
        None => None,
        Some(Value::Text(t)) if is_datetime(t) => Some(t.clone()),
        Some(_) => return Err(Invalid("updatedAt must be an atproto datetime")),
    };
    Ok(NotificationPrefs {
        new_posts,
        created_at: datetime(value, "createdAt")?,
        updated_at,
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        validate_record, Record, NEW_POSTS_ALL, NEW_POSTS_GROUPS, NOTIFICATION_PREFS, POST,
        SPACE_TYPE,
    };
    use std::collections::BTreeMap;
    use umbrae_core::drisl::Value;
    use umbrae_core::uri::SpaceRef;

    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const NOW: &str = "2026-11-30T10:00:00.000Z";
    const LATER: &str = "2026-11-30T11:00:00.000Z";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn prefs(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        let mut m: BTreeMap<String, Value> = [
            ("$type".to_owned(), t(NOTIFICATION_PREFS)),
            ("createdAt".to_owned(), t(NOW)),
        ]
        .into();
        m.extend(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())));
        m
    }

    fn check(
        owner: &str,
        skey: &str,
        author: &str,
        rkey: &str,
        m: &BTreeMap<String, Value>,
    ) -> Result<Option<Record>, crate::Invalid> {
        let uri = SpaceRef::new(owner, SPACE_TYPE, skey)
            .unwrap()
            .record(author, NOTIFICATION_PREFS, rkey)
            .unwrap();
        validate_record(&uri, m)
    }

    fn in_only_me(m: &BTreeMap<String, Value>) -> Result<Option<Record>, crate::Invalid> {
        check(ALICE, "self", ALICE, "self", m)
    }

    #[test]
    fn the_owners_record_at_self_in_only_me() {
        // Every field, an absent newPosts, and an unknown value all validate;
        // the raw value is kept.
        for (m, want, updated) in [
            (
                prefs(&[("newPosts", t(NEW_POSTS_GROUPS)), ("updatedAt", t(LATER))]),
                Some(NEW_POSTS_GROUPS),
                Some(LATER),
            ),
            (
                prefs(&[("newPosts", t(NEW_POSTS_ALL))]),
                Some(NEW_POSTS_ALL),
                None,
            ),
            (prefs(&[]), None, None),
            (
                prefs(&[("newPosts", t("following"))]),
                Some("following"),
                None,
            ),
            // Unknown fields pass, a hidden URI in one included: later
            // exceptions will name groups.
            (
                prefs(&[
                    ("newPosts", t(NEW_POSTS_GROUPS)),
                    (
                        "exceptions",
                        Value::Array(vec![t(&SpaceRef::new(BOB, SPACE_TYPE, "3mbbbbbbbbbb2")
                            .unwrap()
                            .to_string())]),
                    ),
                ]),
                Some(NEW_POSTS_GROUPS),
                None,
            ),
        ] {
            match in_only_me(&m) {
                Ok(Some(Record::NotificationPrefs(p))) => {
                    assert_eq!(p.new_posts.as_deref(), want);
                    assert_eq!(p.created_at, NOW);
                    assert_eq!(p.updated_at.as_deref(), updated);
                }
                other => panic!("{m:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn anywhere_else_or_by_anyone_else_is_refused() {
        let m = prefs(&[("newPosts", t(NEW_POSTS_GROUPS))]);
        // A group, followers, the profile, everyone and a community space.
        for skey in [
            "3mbbbbbbbbbb2",
            "followers",
            "profile",
            "everyone",
            "c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(check(ALICE, skey, ALICE, "self", &m).is_err(), "{skey}");
        }
        // Bob's record in Alice's only-me; Alice's at another key.
        assert!(check(ALICE, "self", BOB, "self", &m).is_err());
        assert!(check(ALICE, "self", ALICE, "3mbaaaaaaaaa2", &m).is_err());
        // The block space refuses it with everything else but blocks.
        assert!(check(ALICE, "blocks", ALICE, "self", &m).is_err());
        // Another space type isn't Umbrae's hidden-posts space at all.
        let elsewhere = SpaceRef::new(ALICE, "com.example.space", "self")
            .unwrap()
            .record(ALICE, NOTIFICATION_PREFS, "self")
            .unwrap();
        assert!(validate_record(&elsewhere, &m).is_err());
    }

    #[test]
    fn malformed_fields_are_refused() {
        let long = "x".repeat(65);
        let exactly = "x".repeat(64);
        assert!(in_only_me(&prefs(&[("newPosts", t(&exactly))])).is_ok());
        for bad in [
            prefs(&[("newPosts", t(&long))]),
            prefs(&[("newPosts", Value::Integer(1))]),
            prefs(&[("newPosts", Value::Bool(true))]),
            prefs(&[("updatedAt", t("yesterday"))]),
            prefs(&[("updatedAt", Value::Integer(0))]),
            prefs(&[("createdAt", t("2026-11-30"))]),
            prefs(&[("$type", t(POST))]),
        ] {
            assert!(in_only_me(&bad).is_err(), "{bad:?}");
        }
        let mut missing = prefs(&[]);
        missing.remove("createdAt");
        assert!(in_only_me(&missing).is_err());
    }
}
