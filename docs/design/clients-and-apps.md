# Clients and apps

## OAuth scopes

`space:` scopes default the authority to `self`: the signing-in user's own spaces. Acting in other people's spaces needs `authority=*`. The `action` parameter defaults to `read create update delete`; `action=read` limits a grant to reads.

| Use | Scope |
|---|---|
| post, reply, like and repost in groups, including other people's | `space:tools.umbrae.space?authority=*&collection=tools.umbrae.post&collection=tools.umbrae.like&collection=tools.umbrae.repost` |
| the user's own groups and only-me (create, members, delete) | `space:tools.umbrae.space?collection=tools.umbrae.group&collection=tools.umbrae.bookmark&collection=tools.umbrae.list&collection=tools.umbrae.listitem&collection=tools.umbrae.exemption&collection=tools.umbrae.listSubscription&collection=tools.umbrae.follow&collection=tools.umbrae.notificationPrefs&manage=create&manage=update&manage=delete` |
| own shared lists | `space:tools.umbrae.listSpace?collection=tools.umbrae.list&collection=tools.umbrae.listitem&manage=create&manage=update&manage=delete` |
| reading lists the user subscribes to | `space:tools.umbrae.listSpace?authority=*&action=read` |
| the user's own community spaces (create one, then post, reply, like, repost, feed and gate there) | `space:tools.umbrae.space?collection=tools.umbrae.post&collection=tools.umbrae.like&collection=tools.umbrae.repost&collection=tools.umbrae.feed&collection=tools.umbrae.threadgate&collection=tools.umbrae.postgate&manage=create` |
| the user's hidden profile and its status (create the profile space, write the records, add a community app to `allowedApps`) | `space:tools.umbrae.space?skey=profile&collection=tools.umbrae.profile&collection=app.bsky.actor.status&manage=create&manage=update` |
| a serving app that fetches the owner's profile delegations itself | `space:tools.umbrae.space?skey=profile&action=read` |
| verifications, feed generators and starter packs in the user's own groups, followers and everyone spaces, and own community spaces | add `collection=app.bsky.graph.verification&collection=tools.umbrae.feedGenerator&collection=tools.umbrae.starterpack` to the own-spaces and own-community-spaces scopes above |
| opting out of a reference list in others' groups, followers or everyone spaces | `space:tools.umbrae.space?authority=*&collection=tools.umbrae.listOptOut` |
| opting out in a community | add `collection=tools.umbrae.listOptOut` to the own-community-spaces scope |
| the user's block space (create and delete it, block and unblock) | `space:tools.umbrae.space?skey=blocks&collection=app.bsky.graph.block&manage=create&manage=delete` |
| a serving app that fetches the owner's block delegations itself | `space:tools.umbrae.space?skey=blocks&action=read` |
| removing a blocked account from the user's groups, followers and list spaces | the existing `manage=update` on those scopes |
| a private account's own private space (create it, move records in and out, write the rules, approve and remove followers, change serving app) | `space:tools.umbrae.private?collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.threadgate&collection=app.bsky.feed.postgate&collection=tools.umbrae.private.rules&collection=tools.umbrae.private.approval&manage=create&manage=update&manage=delete` |
| replying, liking, reposting and quoting in others' private spaces | `space:tools.umbrae.private?authority=*&collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.postgate` |
| a labeler writing and deleting in-space labels in others' spaces (unverified against a PDS) | `space:tools.umbrae.space?authority=*&collection=com.atproto.label.record&action=create&action=delete` |

**All of Umbrae in one consent.** A client that wants every Umbrae permission at once, including collections added later to these space types, can ask for these six instead of the rows above. Every write still passes each space's own policy.

| Use | Scope |
|---|---|
| everything in the user's own Umbrae spaces (groups, only-me, followers, profile, blocks, everyone, community) | `space:tools.umbrae.space?collection=*&manage=create&manage=update&manage=delete` |
| reading and writing in others' Umbrae spaces (replies, likes, reposts, quotes, opt-outs) | `space:tools.umbrae.space?authority=*&collection=*` |
| the user's own private space | `space:tools.umbrae.private?collection=*&manage=create&manage=update&manage=delete` |
| interacting in others' private spaces | `space:tools.umbrae.private?authority=*&collection=*` |
| the user's own shared lists | `space:tools.umbrae.listSpace?collection=*&manage=create&manage=update&manage=delete` |
| reading lists the user subscribes to | `space:tools.umbrae.listSpace?authority=*&action=read` |

`manage=create` covers `createSpace`, `manage=update` covers `putMembers`, `removeMembers` and `updateSpace`, and `manage=delete` covers `deleteSpace`.

A community space is only ever read by its author and the community's app, so no client asks for `authority=*` on one: members read communities through the app.

A private space is read only by its owner and its serving app. `authority=*` there is for writing interactions into the owner's space; viewers read through the app's `tools.umbrae.private.*` methods.

## Reading another account's space

The only way to a space credential is `authorizeSpaceSync`. Clients and serving apps both use it.

1. **On the reader's own PDS:** call `com.atproto.space.getDelegationToken {space}`.
   - It needs a full-access OAuth session (no app passwords) with a scope that allows reading the space.
   - The token is single-use, valid for 60 seconds, and not bound to a client, so treat it as a bearer secret.
2. **On the space authority's PDS:** call `com.atproto.space.authorizeSpaceSync {space, credentialKey, delegationToken}`.
   - `credentialKey` is a fresh P-256 did:key.
   - Add a client attestation if the space restricts apps with `allowedApps`.
   - The result is a space credential: 600 seconds by default, 3600 at most.
3. **Read** with the credential, plus an RFC 9421 signature from the credential key, using any of these:
   - `com.atproto.space.listWriters`;
   - `getRepo` (a STAR archive with a commit MAC);
   - `listRecords {space, repo, collection?}`, which returns `{records: [{collection, rkey, cid, value?}], cursor?}`;
   - `getRecord`, `listRepoOps` or `getBlob`.

   Space `getBlob` carries no MAC, so check the blob's CID.

A community's app reads members' community spaces without a delegation: step 2 alone, with its own client attestation and no `delegationToken`. The space's policy names the app, which answers `read` for its own attested client while the space's authority is a writer, and nothing for any account.

`umbrae-sync` does all of this for an admitted serving app, over a transport the caller supplies:
- authorization and credentials;
- writer listing;
- full and incremental repo sync, bound to the records it already holds;
- update notifications (`notifySpaceUpdate`);
- validation by space type.

A space type it doesn't handle, such as a list space, comes back as unknown and is never served. A `com.atproto.label.record` in an Umbrae or private space comes back as its own kind (`Checked::SpaceLabel`); whose count is the `umbrae` crate's rule.

### Keeping a copy honest

- **A daily full fetch.** Op replay never learns that a host took a record down, so at least once a day the app drops each repo's cursor before `sync_space`, and every repo is fetched with `getRepo`.
- **`RecordsTakendown`** (atproto-pds): while any record in a repo is taken down at its host, `getRepo` refuses the whole repo. `sync_space` reports `RepoChange::TakenDown`: the cursor is kept, and the app serves only the held records whose `(collection, rkey, cid)` `listRecords` still lists, dropping the rest. That listing isn't verified, so it only ever removes. A record `listRepoOps` returns but `listRecords` doesn't list is never served.
- **Known limit:** atproto-pds returns a taken-down record's value in `listRepoOps`, so op replay can serve it for up to a day, until the next full fetch.
- **An authority taken down at its host:** the reference PDS sends no update notifications for its spaces while the takedown or a deactivation lasts. Writers' writes are still accepted and sequenced. The first notification after the restore names the last missed update as its `prevSpaceRev`, so `Update::follows_gap` is true and the app syncs from its cursor, which catches up through `listWriters`. A registration that lapsed meanwhile gets its `registrationExpired` at that first update. atproto-pds keeps sending them.

## App methods

Every app that serves or manages Umbrae spaces (a serving app, a private account's app, a community app, a PDS managing its own communities) answers the same `tools.umbrae.*` methods, so clients write them once: `tools.umbrae.community.*`, `tools.umbrae.private.*`, `tools.umbrae.actor.*`, `tools.umbrae.feed.*` and `tools.umbrae.space.*`. Umbrae names an app only by a service ref the client already holds. The rules below are in the `umbrae` crate's `app` and `handoff` modules.

### Calling an app

- **Service auth through the caller's PDS:** the client calls its own PDS with `atproto-proxy` set to the app's service ref, and the PDS mints the service JWT: `iss` the caller, `lxm` the method, `aud` the app's DID or its ref. No other header is needed.
- **Which ref:** the one the client already holds for that app: a community ref's `app` for `tools.umbrae.community.*`, a private account's declared `servingApp` for its methods, and the client's own serving app for its own reads.
- **The service entry:** an app serves all of these at one entry in its DID document. `#umbrae_app` is the conventional id, which an app new to Umbrae uses; a ref names whatever id the app publishes, and clients use it as given.
- **Transport:** queries are `GET` with query parameters (arrays repeated), procedures `POST` with JSON. Every answer to an authenticated call carries `Cache-Control: private, no-store` and `Vary: Authorization`. An app that doesn't serve a family answers `MethodNotImplemented` (501), and clients stop calling it there. `429 RateLimitExceeded` as usual, per caller.

### Answers

- **Admission:** every method may answer `NotAdmitted` (403): the app doesn't serve this account at all, a ban included. Who it admits is the app's own business. `NotAllowed` (403) stays for an admitted caller lacking a role a method needs.
- **Not found:** a method that names one object answers that object's error (`CommunityNotFound`, `RecordNotFound`, `AccountNotFound`, `ProfileNotFound`, `BlobNotFound`, `SpaceNotFound`; `UnknownFeed` on `getFeedSkeleton`) when it's missing **or** the caller may not see it, with the same bytes for both. A list hanging off a named object answers that object's error, never an empty page. Filters (`actor`, `collection`) only narrow: one nothing matches gives an empty page, so a filter never reveals membership.
- **Batches** never error per item: an item missing or not allowed comes back as `tools.umbrae.private.getRecords#notFound`, its URI echoed. A string in a batch that isn't a strict `at:space` URI (the legacy `at://…/space/…` form included) is `notFound` too; as a single parameter it's `InvalidRequest`.
- **What a view may name:** an answer names a hidden record's URI only when the caller supplied it, or may see that record now. So a placeholder carries no URI, a served value has the references the viewer can't follow removed, and a cursor that may encode an item left out is sealed.

### Paging and order

- **A cursor is a position only.** Everything is checked again, live, on every page, whatever other parameters come with it.
- **A full page** (`limit` items) carries a cursor: the position of the last item returned. **A short page** carries one only when the app stopped at its own work bound before filling it: the last position it examined, which may be an item it left out, so that cursor is **sealed**, encrypted and authenticated, bound to the caller and the method (`umbrae_core::cursor`). Otherwise a short page is the end. The app fills pages from further down the list however much it filters, so a cursor's presence never depends on what the caller can't see, and a heavily filtered list doesn't make every call scan everything (`fill_page`).
- **A malformed or unopenable cursor** is `InvalidRequest`, as is a `limit` outside 1 to 100 (default 50) or any other out-of-range parameter: limits refuse, never clamp.
- **Order:** `sortAt` is the earlier of the record's `createdAt` and the app's first sighting of it (`sort_at`), served to the millisecond; lists run by `(sortAt, uri)`, descending.
- **The private surface** follows the same rule since 0.11.0, `getTimeline` included.

### The delegation handoff

`tools.umbrae.space.putDelegations` hands an app delegation tokens for the spaces it reads on the caller's behalf, at any app that does. It replaced `tools.umbrae.community.registerProfile` and `registerBlocks`, removed in 0.11.0.

- **Input:** `{delegations: [{space, token?, withdraw?}]}`, 0 to 25 entries, each exactly one of a token (from `getDelegationToken`) and `withdraw: true`. An empty list just polls. Duplicates fold: one result per distinct space, from its first entry.
- **Output:** `{results: [{space, status}], wanted, callAgainBy, appClientId?}`.
- **Statuses:**

| Status | Means | The client |
|---|---|---|
| `ok` | the app holds a fresh credential; for a profile or block space, it has also synced it | nothing more |
| `pending` | still working when the app's time ran out | doesn't mint again until `wanted` lists it or `callAgainBy` |
| `refused` | the space's host refused: no such space, the token spent or expired, or `allowedApps` leaves the app out | fixes the cause (create the space, add `appClientId`), then mints again |
| `invalid` | the entry is malformed, the token isn't the caller's or isn't for this space, or the caller may not delegate this kind of space | stops: a client bug |
| `notWanted` | the app doesn't read this kind of space by delegation, or doesn't want it from this caller | stops sending it there |
| `unavailable` | a transient failure, at the host or the app | tries again later |
| `withdrawn` | a withdraw was done | nothing more |

- **Kinds** (`delegation_kind`): `profile`, `blocks` and only-me from their authority; `followers` and groups from their authority or a reading member; `everyone` from its authority or an account the space admits (the host decides). A community space is `notWanted` (the community app reads it with its own attestation, `registerSpace`), as is any other space type. An app takes only the kinds it serves. `profile` goes to the owner's serving apps and the app of each community its audiences name; `blocks` to every app gating the owner's hidden content; only-me to the owner's own serving app only.
- **Per entry** the app checks it (`check_entry`), may pre-check the token's `iss`, `sub` and expiry (`token_matches`), calls `authorizeSpaceSync` at the space's host with its own attestation and notification registration, and stores the credential: one per space, whoever delegated, the newest winning. For a profile or block space it syncs before answering `ok`.
- **Dropping a held copy**, one rule for every kind: on `SpaceDeleted` from the host, at once; on a withdraw by the space's authority (anyone else's is `invalid`), which also cancels any entry for the space still in flight; and after the authority's host changed, by `missing_space`'s rule, a block list applying until it's dropped so a migration never unblocks. Nothing else drops one: a refused or spent token, a transport failure, or `SpaceNotFound` before any host change keeps what the app holds (`handoff_status`).
- **Deleting a delegated space** is: delete it, then send `{space, withdraw: true}` to every app it was handed to. The client keeps that list; an app it misses keeps its last copy until the owner's next handoff or withdraw there.
- **`wanted`** (at most 25): spaces the app has already held a copy of, of kinds it takes, that the caller may delegate and read now, whose credential is missing, expired or close to expiry by the app's own margin; plus those it answered `pending` or `unavailable` to this caller that haven't landed. Never a space the caller can't read, never one the app has never synced, and it doesn't say who else delegated. A client answers it only for spaces it would hand that app anyway: `wanted` never widens what a client hands over.
- **`callAgainBy`:** when to call again, the app's choice within its credentials' lifetimes. The app's time budget, concurrency and margin are its own, and its documentation names them.
- **When a client calls it:** after every write to its profile or block space, at each serving app it uses and at the app of every community its profile names before or after the write (profile) or where it's a member (blocks); after joining or rejoining a community; after migrating, for every space it delegates; at `callAgainBy`; and when `wanted` lists a space it would hand that app. A serving app holding the owner's OAuth session may mint the tokens itself instead.
- **A community app** takes `profile` and `blocks` only, from members of one of its communities (`community_app_takes`), and `notWanted` from anyone else. It keeps them only while the owner is a member, and holds none after that until the next handoff. An app that is also the owner's serving app keeps what it holds in that role.

### Reading surfaces, by space kind

| Space | Read through | At |
|---|---|---|
| a group or followers space | `tools.umbrae.space.*`, or directly with the member's own credential | the client's serving app, or any app it handed the space to |
| only-me | `tools.umbrae.space.*` (served to its authority alone, unredacted), or directly | the owner's serving app |
| an everyone space | `tools.umbrae.space.*` | the `managingApp` of the space's published policy, only |
| a community space | `tools.umbrae.community.*` | the community's app |
| a private space | `tools.umbrae.private.*` | the private account's `servingApp` |
| the profile space | `tools.umbrae.actor.getProfile`, `getProfiles` | the viewer's serving app |

- **`tools.umbrae.space.*`:** `getTimeline {space?, actor?}`, `getPostThread`, `listInteractions {subject}`, `listRecords {space, collection}`, `getRecords`, `getBlob` and `listSpaces {kind?}`, with the views in `tools.umbrae.space.defs`. An app serves a group or followers space only from a fresh copy (an unexpired credential, and a last sync that succeeded), to its authority and the current members with `read` in that copy's member list (`serves_space`, `is_fresh`). Anyone else gets `SpaceNotFound`, exactly as for a missing space. A removed member stops being served within the app's notification delay, and never later than the credential that last synced it expires. `listSpaces` lists only spaces the caller is a member or authority of, never someone else's everyone space.
- **A public subject:** `tools.umbrae.space.listInteractions` also takes a public `at://` record, and lists the hidden quotes of it in the spaces the app serves the caller (`public_quote_listed`), never from others; a public post whose postgate disables quoting, or whose postgate the app doesn't know yet, has its hidden quotes detached and left out.
- **Who can reply:** post views carry `replyGate {allow}` (the root's rule kinds) and `viewer.replyDisabled`, computed from exactly the inputs the app enforces with (`effective_reply_kinds`, `gate_admits`). On the private surface, the client reads the gates with `getRecords` and decides itself.
- **Replies to public posts:** clients don't write a hidden reply to a public post into an Umbrae space; validation refuses it and no app serves it. Where a user would reply to a public post into an audience, the client offers to quote the post into the space instead. A private account's own replies go into its private space, as before.
- **Batch profiles:** `tools.umbrae.actor.getProfiles {actors}` (1 to 25 DIDs) answers each as `getProfile` would, with `#notFound {did}` wherever `getProfile` answers `ProfileNotFound`, a block either way included; a client tells a block apart with `getRelationships`.

### Notifications

One surface at every app, `tools.umbrae.notification.*`, covers everything that app serves: private spaces, the community spaces it manages, and the group, followers, only-me and everyone spaces it serves.

| Method | Input | Output |
|---|---|---|
| `listNotifications` | `limit?`, `cursor?`, `reasons?` | `{notifications, cursor?, seenAt?}` |
| `getUnreadCount` | none | `{count, lowerBound?}`, at most 1000 |
| `updateSeen` | `{seenAt}` | `{}` |
| `putPreferences` | `{newPosts}` | `{callAgainBy}` |

- **Reasons:** `like`, `repost`, `reply`, `quote`, `mention`, `subscribed-post`, `follow-request`, `follow-approved`, `join-request`, `invite` and `join-approved`. One per record and recipient: `reply` over `quote` over `mention` over `subscribed-post`. In community and Umbrae spaces, a `reply` goes to the parent's author and the derived root's (`space_notify_targets`), never a root the record merely claims on a held chain.
- **Shown only while the read would show the record** to the recipient now (`record_notification_shown`): a mention notifies only accounts that may read the space, a public author quoted in a group it isn't in gets nothing, and a removed member loses every notification from the space. Gates apply there too; in a private space, as before, gates are the client's.
- **`getUnreadCount`** stops at 1000 unread items, and at the app's own work bound over the candidates it examines (`count_unread`), so a flood of items the caller can't see never makes it scan without bound. `lowerBound` says the count may be higher; clients show it as "N+".
- **`putPreferences`** sends the new-post level (`tools.umbrae.notificationPrefs`' `newPosts`) to an app that doesn't read the caller's only-me. The client reads the record fresh before every send, and calls at its serving apps, the community apps it polls, and any app whose `listSpaces` lists a group or followers space for it: after every write to the record, after joining a community, at its first poll of such an app in each session, and by `callAgainBy` (never less than 7 days ahead). A level not sent again reads as `off` there, with no backfill.
- **Which apps to poll:** every distinct app among its serving apps, the private-account apps the private surface lists, the `app` of every community `listMyCommunities` returns, the app of every community invite link it followed and hasn't answered, the apps where it moderates, the apps it handed a group or followers space to, and the managing app of its own everyone space.
- **Merging** with `app.bsky.notification.listNotifications` by `indexedAt`: dedup a record by `uri`, keeping the higher reason; dedup a row by `(reason, community, author)`; an item is read if any app holding it says so. Summed counts are an upper bound; an exact badge counts unread items in the merged list. Send the same `seenAt` to each app with `updateSeen`.
- **No fallback:** an app answering `MethodNotImplemented` has no Umbrae notifications for the client. `tools.umbrae.private.listNotifications`, `getUnreadCount` and `updateSeen` were removed in 0.11.0.

## Blobs

- **Write the record right after the upload.** atproto-pds deletes a blob nothing references after a grace period (24 hours by default). Clients write the record referencing a blob in the same flow as its `uploadBlob`; if that write didn't happen, upload again. This covers post images and video, profile avatars, banners and link icons, and labeler profile images.
- **Drafts** keep a blob's bytes locally, never just its CID.
- **Replacing a blob** drops the old one once nothing references it: at once on the reference PDS, after the grace on atproto-pds. `BlobNotFound` for a blob no current record names is normal; for one a current record names, the blob is unavailable, not an error.

## Moving to another PDS

Space URIs name DIDs, never hosts, so no record is rewritten when an account moves. Notification registrations, credential revocations and deleted-space tombstones don't carry over, and the new host has its own `#atproto_kem` key and an empty op log.

- **Syncing apps** watch `#identity` events for every authority and writer whose spaces they sync. When an account's `#atproto_pds` changes, `host_changed` drops its repo's cursor, so its repos are fetched in full once; the app drops its cached endpoint and KEM key, and for an authority authorizes again at the new host, registering for notifications again. A `RepoDeactivated` from a host is retried once with the DID document resolved afresh.
- **Already handled:** a failed MAC is retried with the KEM key re-resolved, and an op log that can't bridge the cursor falls back to a full fetch.
- **A space deleted before the move** answers `SpaceNotFound` at the new host. After a host change, `missing_space` says to stop serving it at once and drop its copy after 72 hours unless it answers again. Before any host change, only `SpaceDeleted` drops data.
- **Lost revocations:** for up to 60 minutes the new host may accept a credential the old one revoked, within the existing bound of an hour.
- **Community spaces** keep their policy, `managingApp` included, and the new host asks the same `checkAccess`. After migrating, the writer's client calls `registerSpace` at each community app where it's a writer.
- **Delegated spaces:** after migrating, the client hands every space it delegates to each app again ([The delegation handoff](#the-delegation-handoff)).
- **Groups:** policy and members move with the space, in its configuration (`importSpaceMeta`). Members' repos don't move.
- **Published policy and member records aren't imported.** Only the PDS writes `com.atproto.space.policy` and `com.atproto.memberspace.member` records, so the reference PDS drops them from a repo archive in `importRepo`, and in the authority's own repo publishes them again from the imported configuration. A member record added to an archive grants nothing. atproto-pds keeps an archive's records as they are, so there the published list is the one the archive carried. Readers see the authority's repo at a new rev and fetch it in full, as after any import.
- **The hidden profile:** see [Moving to another PDS](accounts.md#moving-to-another-pds).
- **A labeler** moves its in-space labels with its repos, one space at a time. They aren't signed, so nothing is re-signed. Its labeler space moves as any authority's space, and its `labelKey` is in its policies record.

## Detecting spaces support

A PDS supports spaces if an unauthenticated `com.atproto.space.getSpace` probe answers `401`. `describeServer` doesn't say.

## Lexicon resolution

A PDS resolves the space type's lexicon when a user grants `space:` scopes. The `tools.umbrae.*` lexicons are published as `com.atproto.lexicon.schema` records, with record key = NSID, on the account that `_lexicon.umbrae.tools` points to. They're republished with every release. Methods under their own NSID authorities resolve through their own records: `tools.umbrae.community.*` through `_lexicon.community.umbrae.tools`, `tools.umbrae.private.*` through `_lexicon.private.umbrae.tools`, `tools.umbrae.actor.*` through `_lexicon.actor.umbrae.tools`, `tools.umbrae.feed.*` through `_lexicon.feed.umbrae.tools`, `tools.umbrae.space.*` through `_lexicon.space.umbrae.tools`, and `tools.umbrae.notification.*` through `_lexicon.notification.umbrae.tools`. Whoever publishes checks that each resolves before tagging. The records of removed methods stay published, each saying it was removed and what replaces it, so an older client still resolves them.

## Lexicon parity

Every upstream atproto record type has an Umbrae equivalent for hidden data, or is marked as a gap or not applicable. Nothing is left out silently.

- **The map** is `umbrae/crates/umbrae-lexicons/parity.json`. Each upstream record type has an entry:
  - `covered`, with its Umbrae equivalents: a `tools.umbrae.*` record, or the native record (`"native": true`) in a space type that declares it. Records the PDS writes itself, the published policy and member list, are marked `infrastructure`.
  - `gap`, with a `plan` field.
  - `n/a`, with the `reason`.
  - `fields`, optional: upstream properties Umbrae leaves out or diverges on, each with why.
  - `reviewed`: the hash of the upstream definition as last reviewed.

  Third-party record types that the reference PDS happens to bundle are listed under `outOfScope`.
- **The snapshot** is `umbrae/crates/umbrae-lexicons/upstream/`. It holds every record type of bluesky-social/atproto's and bluesky-social/bsky's `lexicons/`, with every definition each one reaches by `ref` or `union`. The spaces records (`com.atproto.space.policy`, `com.atproto.memberspace.member`) come from bluesky-social/atproto at the reference PDS commit that `scripts/build-reference-pds.sh` pins. It also holds the third-party records the reference PDS bundles that aren't on either `main`, as generated `.defs.js` files from that image, with their imports. `SOURCES.json` says which commit and image each file came from.
- **The check** is `tests/parity.rs`, part of `scripts/ci.sh`. It never touches the network. It fails when:
  - an upstream record type has no entry, or an entry names one that's gone;
  - a record type's hash differs from `reviewed`. The hash covers the record's whole reference closure, in canonical form, so a change to a shared definition such as `app.bsky.richtext.facet` trips every record that reaches it. Line endings, indentation and key order never do;
  - the snapshot is incomplete, or an entry is malformed;
  - an equivalent isn't a real Umbrae record, or isn't declared by its space type;
  - a space type declares a native record the map doesn't list there, or both a native record and its `tools.umbrae.*` twin.
- **The refresh:** `scripts/refresh-upstream-lexicons.sh [atproto-ref] [bsky-ref]` needs Docker and the image `scripts/build-reference-pds.sh` builds. The atproto ref defaults to that script's pin and must match the image's commit; the bsky ref defaults to `main`. It sparse-clones both repositories, copies `@atproto/pds/dist/lexicons/` out of the reference image, rewrites the snapshot, and prints the record types added, removed or changed. Review each change, update `parity.json` (its fields, the Umbrae side and `reviewed`), and commit both together. Run it before every release tag, and whenever upstream announces lexicon changes.
- **Native or Umbrae's own:** a new equivalent is the native record where Umbrae adds no fields and changes no meaning. An `at:space` URI naming a record in the same audience doesn't count as a change. Otherwise it's a `tools.umbrae.*` record. A space type never accepts both for one concept.

## Versioning

Umbrae uses semver, with Cargo's pre-1.0 rule:
- a minor bump (0.x.0) is breaking;
- a patch (0.x.y) is compatible.

The public record and change enums are `#[non_exhaustive]`:
- **For consumers:** match them with a wildcard arm that fails closed (refuse, hide or report).
- **What it allows:** new record types can arrive in a patch.

See the [changelog](../../CHANGELOG.md).
