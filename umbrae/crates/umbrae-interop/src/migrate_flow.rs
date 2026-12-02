//! `com.atproto.space.importRepo`, as an account migrating in calls it: the
//! owner of a group exports its own repo there with `getRepo`, adds a
//! member record naming an account that isn't a member, and imports the
//! archive back. The reference PDS writes policy and member records itself,
//! so it drops the archive's and publishes them again from the space's
//! configuration: the published member list, which Umbrae reads access
//! from, still names only the real members. atproto-pds keeps the
//! archive's records as they are ([`crate::DIFFERENCES`]).

use crate::sync_flow::umbrae_flow_ctx;
use crate::{create_account, Account, Pds, Report};
use serde_json::json;
use umbrae::access::can_view_space;
use umbrae::space::{group_policy, group_space};
use umbrae::{SpaceState, SPACE_TYPE};
use umbrae_core::commit::Commit;
use umbrae_core::drisl::Value as D;
use umbrae_core::policy::{did_to_record_key, MEMBER_RECORD, POLICY_RECORD};
use umbrae_core::repo_archive::{read_repo_archive, write_repo_archive, ArchivedRecord};
use umbrae_core::uri::SpaceRef;
use umbrae_core::LtHash;
use umbrae_lexicons::POST;

const SKEY: &str = "3mbbbbbbbbbm2";
const CREATED: &str = "2025-01-14T10:00:00.000Z";

/// The owner's own repo in the space, read with its session.
fn export(
    pds: &Pds,
    space: &SpaceRef,
    owner: &Account,
    when: &str,
) -> Result<(Commit, Vec<ArchivedRecord>), String> {
    let r = pds
        .get(
            "com.atproto.space.getRepo",
            &[("space", &space.to_string()), ("repo", &owner.did)],
            &owner.auth(),
        )?
        .ok(&format!("getRepo {when}"))?;
    read_repo_archive(&r.body).map_err(|e| format!("getRepo {when}: archive: {e}"))
}

fn state(space: &SpaceRef, records: &[ArchivedRecord]) -> SpaceState {
    SpaceState::from_authority_records(
        space.clone(),
        records
            .iter()
            .map(|r| (r.collection.as_str(), r.rkey.as_str(), &r.value)),
    )
}

pub(crate) fn run(pds: &Pds, report: &mut Report) -> Result<(), String> {
    let owner = create_account(pds, "imowner")?;
    let member = create_account(pds, "immember")?;
    let stranger = create_account(pds, "imstranger")?;
    let space = group_space(&owner.did, SKEY).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let mut policy = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": SKEY, "policy": policy }),
        &owner.auth(),
    )?
    .ok("createSpace import")?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": member.did, "read": true, "write": true }] }),
        &owner.auth(),
    )?
    .ok("putMembers import")?;
    pds.post(
        "com.atproto.space.createRecord",
        &json!({ "space": space_str, "repo": owner.did, "collection": POST, "rkey": "3mbaaaaaaam22",
            "record": { "$type": POST, "text": "moving", "createdAt": CREATED } }),
        &owner.auth(),
    )?
    .ok("createRecord import")?;

    // The export, and the same archive with a member record added.
    let (commit, records) = match export(pds, &space, &owner, "before the import") {
        Ok(x) => x,
        Err(e) => {
            report.check(
                "import: the owner exports its own group repo with getRepo",
                Err(e),
            );
            return Ok(());
        }
    };
    let ctx = umbrae_flow_ctx();
    let before = state(&space, &records);
    let member_rkey = did_to_record_key(&member.did);
    let template = records
        .iter()
        .find(|r| r.collection == MEMBER_RECORD && r.rkey == member_rkey)
        .cloned()
        .ok_or_else(|| format!("no published member record for {}", member.did))?;
    let forged_rkey = did_to_record_key(&stranger.did);
    let mut forged = records.clone();
    forged.push(ArchivedRecord {
        rkey: forged_rkey.clone(),
        ..template
    });
    forged.sort_by(|a, b| {
        format!("{}/{}", a.collection, a.rkey)
            .as_bytes()
            .cmp(format!("{}/{}", b.collection, b.rkey).as_bytes())
    });
    let mut hash = LtHash::new();
    for r in &forged {
        hash.add_record_cid(&r.collection, &r.rkey, &r.cid);
    }
    let forged_commit =
        Commit::new(&owner.did, space.clone(), commit.rev(), &hash).map_err(|e| e.to_string())?;
    let archive = write_repo_archive(
        &forged_commit,
        forged
            .iter()
            .map(|r| (r.collection.as_str(), r.rkey.as_str(), r.bytes.as_slice())),
    )
    .map_err(|e| e.to_string())?;
    // Our own reader accepts it, and reads the stranger in as a member.
    let ours = read_repo_archive(&archive).map_err(|e| format!("forged archive: {e}"))?;
    let forged_state = state(&space, &ours.1);

    let r = pds.post_bytes(
        "com.atproto.space.importRepo",
        "application/vnd.dasl.star",
        &archive,
        &owner.auth(),
    )?;
    let imported = r.status;
    let after = match export(pds, &space, &owner, "after the import") {
        Ok((_, after)) => after,
        Err(e) => {
            report.check(
                "import: after importRepo, the owner's repo reads back as a valid archive",
                Err(format!("import HTTP {imported}; {e}")),
            );
            return Ok(());
        }
    };
    let after_state = state(&space, &after);
    let has = |records: &[ArchivedRecord], collection: &str, rkey: &str| {
        records
            .iter()
            .any(|r| r.collection == collection && r.rkey == rkey)
    };
    let kept = has(&after, MEMBER_RECORD, &forged_rkey);
    let stranger_in = can_view_space(Some(&stranger.did), &after_state, &ctx);
    let summary = format!(
        "import HTTP {imported}; forged record kept {kept}; stranger reads {stranger_in}; {} record(s) after",
        after.len()
    );
    // The archive was a valid one, which Umbrae would have read the
    // stranger into, and the rest of the repo comes through.
    let premise = !can_view_space(Some(&stranger.did), &before, &ctx)
        && can_view_space(Some(&stranger.did), &forged_state, &ctx)
        && imported == 200
        && has(&after, POST, "3mbaaaaaaam22")
        && has(&after, POLICY_RECORD, "self")
        && has(&after, MEMBER_RECORD, &member_rkey)
        && can_view_space(Some(&member.did), &after_state, &ctx);
    // Dropped, the published list names only the real members; kept, it
    // names the added account too, and Umbrae reads it as a member.
    let got = match (kept, stranger_in) {
        (false, false) => "dropped",
        (true, true) => "kept",
        _ => "inconsistent",
    };
    let want = crate::answer_for(crate::IMPORT_MEMBERS);
    report.check(
        "import: importRepo of the owner's group repo with a member record added keeps the other records; the reference PDS drops the archive's member records and publishes the real ones again, so the added account doesn't read the group (an expected difference)",
        if premise && got == want {
            Ok(format!("{got}: {summary}"))
        } else {
            Err(format!("premise {premise}; {got}, wanted {want}; {summary}"))
        },
    );
    Ok(())
}
