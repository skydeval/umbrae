# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor bump is a breaking change and a patch is compatible, as Cargo treats them.

## [Unreleased]

## [0.12.0] - 2026-12-03

A minor release for a breaking dependency move: the elliptic-curve crates go from the RustCrypto 0.13 line to 0.14, which fixes RUSTSEC-2026-0387 (crypto-bigint 0.5.5, which the 0.13 line uses, branches on secret values in operations meant to be constant-time). The curve crates' types are part of the public API (`tokens::Signer`, `didkey::AnyKey`, `kem::decapsulate`, `httpsig`), so dependents move with them. Nothing changes on the wire: signatures, keys, `did:key`s, KEM shares and MACs are byte-for-byte as before.

### Added
- `invite` notifications (`tools.umbrae.notification.listNotifications`) carry `communityName`, `role`, `inviteState` (`pending`, `joined`, `declined` or `withdrawn`) and `updatedAt`, and stay listed after the invitation is answered or withdrawn. They name the inviting moderator as `author` only when the moderator set `nameInviter` on `tools.umbrae.community.invite` (off by default); otherwise moderators are still never named to members.
- `umbrae_sync::authorize_attested`: a space credential on the app's own client attestation, with no delegation, for an app that syncs a space on its own standing (a community's managing app, which the host asks through `checkAccess`). It sends `space`, `credentialKey`, `clientAttestation` and the optional `notify`, never `delegationToken`, and verifies the credential as `authorize_with_clock` does: the authority's signature (with a key refresh on a bad signature), the space, the issuer and the binding to our key, against the clock read after the answer. `authorize` and `authorize_with_clock` are unchanged and remain the way to sync with a reader's delegation.

### Changed
- **Breaking:** `p256` and `k256` 0.13 → 0.14, with `ecdsa` 0.16 → 0.17, `elliptic-curve` 0.13 → 0.14, `signature` 2 → 3, `sha2` 0.10 → 0.11, `hmac` and `hkdf` 0.12 → 0.13 and `rand_core` 0.6 → 0.10. Public types from these crates (`p256::ecdsa::SigningKey` in `tokens::Signer`, `p256::PublicKey` and `k256::PublicKey` in `didkey`, `p256::SecretKey` in `kem`) are now the 0.14 ones. Keys are generated with the system RNG through `getrandom` 0.4 (`Generate::generate`), in place of `rand_core::OsRng`. Low-S signing and the low-S check on verification are unchanged.
- Interop: the community app also syncs through `umbrae_sync::authorize_attested` and `sync_space`, on its attestation alone. The sync flow deletes a space it's registered for and checks that the host's `notifySpaceUpdate` notice parses as `spaceDeleted` (`com.atproto.space.notifySpaceUpdate#spaceDeleted`), not as an unknown kind, and that authorizing again answers `SpaceDeleted`. `registrationExpired` isn't checked: a registration lapses with its credential, ten minutes after authorizing, longer than a run.
- Interop: `TWO_PDS=1` runs a second PDS (`PDS2_IMPL`, which may differ): an account and its spaces moved between hosts, blobs across the move, a group with a writer on another host, and a private account with a follower on another host. Docs: a known limit after a move, where members left on the old host aren't pushed to the new one until the old account is deleted (accounts.md).
- Parity snapshot refreshed against the spaces beta: bluesky-social/atproto `209184efa72fe60e6374bed5a8e9ad07bf9e0838` and the reference PDS image built from it, replacing the spaces alpha (atproto `cfe729bd97`, `pds-spaces-alpha`). `com.atproto.space.policy` and `com.atproto.memberspace.member` now come from atproto's JSON lexicons instead of the image's generated files, with the same shape, so both stay covered as infrastructure with their `reviewed` hashes moved. No record type was added or removed. The image's files live in `upstream/reference-image/` under `referenceImage` in `SOURCES.json`. `scripts/refresh-upstream-lexicons.sh` defaults the atproto ref to the pin in `scripts/build-reference-pds.sh`, uses that image, and stops if the image was built from another commit (clients-and-apps.md).
- Docs: an app may grandfather hidden replies to public posts that it held before upgrading to 0.11.0, by exact `(uri, cid)`. The list only shrinks, and every other record of that shape is refused (hidden-posts.md).

### Security
- RUSTSEC-2026-0387: crypto-bigint 0.5.5 is no longer in the tree. The 0.14 curve crates use crypto-bigint 0.7, so private-key operations (ECDH for MAC shares, credential, attestation and label signing) no longer go through its secret-dependent branches.

## 0.11.0 - 2026-12-02

A minor release: the app APIs (both parts) ship together, with changes to shipped behaviour. Breaking:
- **No Umbrae reply under a public post.** In every `tools.umbrae.space` space (groups, followers, only-me, everyone and community spaces) a `tools.umbrae.post` whose `reply.parent` or `reply.root` is a public record fails validation, so readers drop it and no app serves it, records already held included. Clients quote the public post into the space instead. A private account's own replies to public posts, in its private space, stay allowed.
- **`validate_record`** refuses a public reply parent or root ("a hidden post can't reply to a public one"), replacing the narrower "a public parent can't have a hidden root".
- **The private read surface serves redacted values:** references the viewer can't follow are removed, as on the community methods. `tools.umbrae.private.getRecords#record` is no longer raw.
- **Removed methods:** `tools.umbrae.private.{listNotifications, getUnreadCount, updateSeen}` (replaced by `tools.umbrae.notification.*`) and `tools.umbrae.community.{registerProfile, registerBlocks}` (replaced by `tools.umbrae.space.putDelegations`), with their Rust constants.
- **`tools.umbrae.private.getTimeline`'s cursor** follows the shared paging rule: a short page may carry a sealed cursor.
- **Rust API:** `umbrae::notify::PrefsHistory` records where the level comes from (`Source`), so `versions()`, `from_versions` and `current()` use `Source`, and `level_at` takes the caller's `Receipts`.
- **Gates with unknown rules:** an unknown rule type in a `tools.umbrae.threadgate` or `tools.umbrae.postgate` no longer invalidates the gate. The gate stays, and the unknown rule admits nobody (in a postgate, disables nothing).

### Added
- App APIs, part 2:
  - Reading groups, followers, only-me and everyone spaces through an app: `tools.umbrae.space.getTimeline {space?, actor?}`, `getPostThread {uri, depth?, parentHeight?}`, `listInteractions {subject, collection?}` (a public `at://` subject lists the hidden quotes of it in the spaces the app serves the caller), `listRecords {space, collection, actor?}`, `getRecords {uris}`, `getBlob {actor, cid}` and `listSpaces {kind?}`, with the views in `tools.umbrae.space.defs` (`#postView`, `#postViewerState`, `#item`, `#threadNode`, `#spaceView`, `#spaceViewerState`, `#replyGate`). A group or followers space is served from a fresh copy (an unexpired credential and a sync that succeeded) to its authority and current members; only-me to its authority alone, unredacted; an everyone space only at its managing app, to the accounts it admits for read.
  - Threads on the private surface: `tools.umbrae.private.getPostThread {uri, depth?, parentHeight?}`, plain thread assembly with `#threadNode`, `#threadPost` and `#publicPost`. A public parent ends the chain; public replies are `#publicPost` nodes, which hold the owner's answers to them. Gates stay the client's.
  - One notifications surface at every app: `tools.umbrae.notification.listNotifications {limit?, cursor?, reasons?}`, `getUnreadCount` (stops at 1000, and at the app's own work bound, with `lowerBound`), `updateSeen {seenAt}` and `putPreferences {newPosts}` → `{callAgainBy}`, covering private, community and Umbrae spaces. New reasons: `subscribed-post`, `join-request`, `invite` and `join-approved`. The new lexicon authority is `notification.umbrae.tools`.
  - `tools.umbrae.actor.getProfiles {actors}` (1 to 25 DIDs): each answered as `getProfile` answers it, with `#notFound {did}` wherever `getProfile` answers `ProfileNotFound`.
  - `replyGate` on `tools.umbrae.community.defs#postView` and the space family's post views: the root's threadgate as rule kinds only (`mention`, `following`, `follower`, `list`), never a list or who passes.
  - NSID and `$type` constants for all of these (`SPACE_GET_TIMELINE`, `NOTIFICATION_LIST`, `ACTOR_GET_PROFILES`, `PRIVATE_GET_POST_THREAD`, `REPLY_GATE` and the rest).
  - `umbrae::app`: `serves_space`, `ServedKind` and `is_fresh` (a copy not fresh is served to nobody, and a failed sync alone doesn't make it wanted); `effective_reply_kinds` and `ReplyKind`; `gate_admits` (the root's author always admitted by its own gate, for enforcement and `replyDisabled` alike); `PublicPostgate` and `public_quote_listed` (a hidden quote of a public post whose postgate disables quoting, or isn't known yet, is detached: served as `#detachedPost`, left out of `listInteractions` and giving no `quote`); `redact_private_value`, the private surface's redaction (an owner's alias of a held record the viewer can't see removed, the owner's rules and approvals always removed, the owner's references to posts no longer held kept as stored); `count_unread` and `UNREAD_CAP`.
  - `umbrae::notification`: `space_notify_targets` (a reply notifies the parent's author and the derived root's, never a claimed one) and `record_notification_shown` (only while the read would show the record to the recipient now).
  - `umbrae::notify`: `Source`, `PrefsHistory::set_source` (dropping the only-me copy hands the level to the receipts; a switch is never deduplicated), `Receipts` (each `putPreferences` level from its receipt until it expires, renewals kept in place, at most `MAX_RECEIPTS`), `call_again_by` and `MIN_CALL_AGAIN_MS` (never less than 7 days).
  - `umbrae::private`: `NotifyReason` gains `SubscribedPost`, `JoinRequest`, `Invite` and `JoinApproved`, with `precedence` (`reply` over `quote` over `mention` over `subscribed-post`), and `is_reply_to` places a held post under its parent in a private thread, a public reply included.
  - Interop coverage on both PDSes: a group served by an app to a member who never delegated, not to an outsider, and to nobody once the credential lapses or the member is removed; a hidden reply to a public post, written straight to the PDS in a group and in a community space, is accepted there and dropped at the app's sync while its quote twin is served; a quote of a public post, and a mention, reach a non-member only once she's a member.
- App APIs, part 1: manager-neutral methods, so every app that serves or manages Umbrae spaces answers the same calls.
  - Community reading, at the community's app: `tools.umbrae.community.getTimeline {key?, actor?, limit?, cursor?}`, `getFeedPosts {feed}`, `getPostThread {uri, depth?, parentHeight?}`, `listInteractions {subject, collection?}`, `listRecords {key, collection, actor?}`, `getRecords {uris}` (up to 25, for bookmarks, list subscriptions, generator skeletons and links) and `getBlob {actor, cid}`, with NSID constants (`COMMUNITY_GET_TIMELINE` and the rest).
  - The views in `tools.umbrae.community.defs`: `#postView` (the record with its `sortAt`, community, reply context, quote, counts, viewer state, labels and feeds), `#postViewerState`, `#embeddedPost`, `#replyContext`, `#detachedPost`, `#item`, `#reasonRepost` and `#threadNode`, with `$type` constants (`POST_VIEW` and the rest, `RECORD_VIEW`, `NOT_FOUND_VIEW`).
  - The delegation handoff, `tools.umbrae.space.putDelegations {delegations: [{space, token?, withdraw?}]}` → `{results: [{space, status}], wanted, callAgainBy, appClientId?}` (`SPACE_PUT_DELEGATIONS`), at any app that reads spaces on someone's behalf, and `umbrae_lexicons::DelegationStatus` for its statuses: `ok`, `pending`, `refused`, `invalid`, `notWanted`, `unavailable`, `withdrawn`.
  - `APP_SERVICE_ID` (`umbrae_app`, the conventional service entry) and `NOT_ADMITTED`.
  - `umbrae::app`: the shared conventions as rules. `page_limit` and `bounded` refuse out-of-range parameters, never clamping; `Position` orders by `(sortAt, uri)` with `sort_at`; `fill_page` fills a page past filtered items, with a plain cursor on a full page and a sealed one only on a short page stopped at the app's work bound; `cursor_string` and `open_cursor` put cursors on the wire. `redact_value` removes every `at:space` reference the viewer can't follow from a served value: `reply` whole unless root and parent are visible and the stored root is the derived one, a record embed (`recordWithMedia` keeping its media), `via`, each unseen entry of `feeds`, and the whole record where `subject`, `list` or `post` goes. `derive_root` derives a post's root along the chain of parents, so a false or stand-in root never escapes the real root's gate. `reply_disabled` for readers, gates and a blocked root or parent.
  - `umbrae::handoff`: `delegation_kind` (profile, blocks, only-me, followers, group, everyone; community and other spaces never by delegation), `may_delegate`, `community_app_takes` (profile and blocks from members only), `fold_entries` (one result per distinct space), `check_entry` (`invalid`, `notWanted`, a withdraw by the authority only), `token_matches` (the optional pre-check of `iss`, `sub` and expiry), `credential_due` and `wanted` (held, due spaces the caller may delegate and read, at most 25).
  - `umbrae_core::cursor`: `plain`, `seal` and `open`. A sealed cursor is encrypted and authenticated with keys from the app's secret (HKDF-SHA256, an HMAC-SHA256 keystream and tag), bound to the caller and the method, so a client can neither read nor forge it.
  - `umbrae_sync::handoff_status` maps a failed `authorizeSpaceSync` or sync to `refused` (a 4xx other than 408 and 429) or `unavailable`, and `MissingSpace::applies` keeps a block list applying while its space is unserved after a host change.
  - Interop coverage on both PDSes: the stand-in app answers `putDelegations` with these rules against the PDS's `authorizeSpaceSync`. A block space handed over is `ok` and synced before the answer, so the blocked member stops seeing the owner's post; a duplicate entry folds; a community space and a non-member's entry are `notWanted`; a profile limited by `allowedApps` is `refused`, then `ok` once the app's client is allowed; the spent token again is `refused` with the held list untouched; `wanted` names only the caller's own held, due spaces, never one the owner never created; a withdraw by anyone but the authority is `invalid`, the authority's drops the list so the post shows again; and a group token is `notWanted` at a community app, `ok` from a member at a serving app, and `invalid` or `refused` from a non-member.
- `tools.umbrae.community.cancelInvitation {key, did}`: a moderator withdraws a pending invitation, leaving the account a stranger with no removal recorded, so it can be invited again or join an open community. Otherwise `InvitationNotPending`.
- `umbrae_sync::authorize_with_clock`, which checks the credential against a time read after the host's answer arrives. With `authorize`, a `now` taken before the request refused a credential the host issued more than 5 seconds later, so a slow answer failed as "issued in the future". `authorize` is unchanged and says to pass the time as late as possible.

### Changed
- `tools.umbrae.post`: a reply's parent and root are hidden posts in its own space; a public parent or root is refused. `tools.umbrae.threadgate`'s empty `allow` means nobody but the post's author, who is always admitted by its own gate.
- `tools.umbrae.feed.getFeedSkeleton` names where clients hydrate posts: `tools.umbrae.space.getRecords` at the serving app for group and followers posts and at the space's `managingApp` for everyone posts, `tools.umbrae.community.getRecords` for community posts. `tools.umbrae.profile` and the space type name `putDelegations` for handing over the profile and block spaces.
- `tools.umbrae.community.defs#detachedPost` may name a public post whose postgate disables quoting; a post view's `quote` says so.
- `NotAdmitted` is in the errors of every app method that lacked it: every served `tools.umbrae.private.*` method (not the PDS's `move`), `tools.umbrae.actor.*` and `tools.umbrae.feed.getFeedSkeleton`.
- `tools.umbrae.private.listRecords` and `listInteractions` take an optional `limit` (1 to 100, default 50).
- `tools.umbrae.private.register` names the handoff for the followers-space grant, and `getCommunity`'s `appClientId` the handoff for the profile.
- Docs: clients-and-apps.md has App methods (calling an app, answers, paging and order, the delegation handoff), the reading surfaces by space kind, the notification poll set, `putPreferences`, `getProfiles`, quoting instead of replying to a public post, and the `actor`, `space` and `notification` lexicon authorities. communities.md, accounts.md, hidden-posts.md and private-accounts.md follow the changes above. Lexicons are republished with this release, the removed methods' records included, saying they were removed.

### Removed
- `tools.umbrae.community.registerProfile` and `registerBlocks`, replaced by `tools.umbrae.space.putDelegations`, and their constants `COMMUNITY_REGISTER_PROFILE` and `COMMUNITY_REGISTER_BLOCKS`.
- `tools.umbrae.private.listNotifications`, `getUnreadCount` and `updateSeen`, replaced by `tools.umbrae.notification.*`, and their constants `PRIVATE_LIST_NOTIFICATIONS`, `PRIVATE_GET_UNREAD_COUNT` and `PRIVATE_UPDATE_SEEN`. No app serves them under 0.11.0.

  The removed methods' schema records stay published from `lexicons/removed/`, which the build doesn't load, each saying it was removed and what replaces it.

## 0.10.17 - 2026-12-02

The interop harness runs against the released atproto spaces beta: Bluesky's reference PDS at bluesky-social/atproto `209184efa72fe60e6374bed5a8e9ad07bf9e0838`. Every check passed on it as it did on the alpha; no Umbrae code needed a change.

### Added
- `tools.umbrae.private.move` reports each batch: the optional outputs `moved` (the records this call moved) and `done` (true when nothing is left to move except refused records). Each call moves up to 200 records in the documented order, `refused` lists the records this call refused, and clients call again until `done` is true.
- `scripts/build-reference-pds.sh` builds the reference PDS image, `atproto-reference:beta-209184efa7`, from the pinned commit with the repository's own Dockerfile. `PDS_IMPL=reference`, the default, runs that image; `PDS_IMPL=alpha` runs the earlier `ghcr.io/bluesky-social/atproto:pds-spaces-alpha` image.
- Interop coverage, on both PDSes:
  - a space parameter in the legacy `at://{did}/space/...` form is refused;
  - while a group's owner is taken down at the host, a writer's post is accepted and, on the reference PDS, no notification is sent; after the restore the next notification follows a gap (`Update::follows_gap`), and a sync from the cursor catches up. atproto-pds keeps notifying, and then there's no gap;
  - `importRepo` of the owner's group repo with a member record added keeps the other records. The reference PDS drops the archive's member records and publishes the real ones again, so the added account doesn't read the group; atproto-pds keeps the added record.

  The two atproto-pds answers are listed in the harness's table of differences. A second table holds where the alpha answers differently from the beta.

### Changed
- Docs: detecting spaces support is the unauthenticated `getSpace` probe alone, as `describeServer` no longer reports `spacesAlpha`. Moving to another PDS says that the reference PDS's `importRepo` drops policy and member records and the new host publishes them again from the space's configuration, and that atproto-pds keeps them (clients-and-apps.md, accounts.md). Keeping a copy honest says that the reference PDS sends no notifications while a space's authority is taken down or deactivated, and how a syncer catches up. overview.md says the PDS refuses the legacy space URI form too. The READMEs name the reference PDS commit. Lexicons are republished with this release.

## 0.10.16 - 2026-12-01

### Changed
- The README carries crates.io, docs.rs, MSRV and license badges, and links each crate to its crates.io and docs.rs pages. This is the first version published to crates.io.
- "atproto spaces" links to the spaces spec on atproto.com.

## 0.10.15 - 2026-12-01

### Changed
- Documentation and test cleanup; no behaviour change. Lexicons are republished with this release.

## 0.10.14 - 2026-12-01

### Changed
- The four library crates (`umbrae-core`, `umbrae-lexicons`, `umbrae`, `umbrae-sync`) can be published to crates.io. They gain repository, readme, keyword and category metadata, the crates depend on each other by version, and `umbrae-lexicons` leaves its parity snapshot and tests out of the package. The interop harness stays unpublished. There's no code change.

## 0.10.13 - 2026-11-30

New-post notifications. An account chooses, in its only-me space, whether its serving app tells it about new posts in its groups and followers spaces, and in its communities too.

### Added
- `tools.umbrae.notificationPrefs` (`NOTIFICATION_PREFS`) at `self` in the owner's only-me space: `{newPosts?, createdAt, updatedAt?}`. `newPosts` has the known values `groups` (top-level posts in the groups and followers spaces the account can read) and `all` (those, plus its communities). `off`, a missing record, a missing `newPosts` or any other value mean nothing. The `tools.umbrae.space` space type lists the collection.
- Validation: `Record::NotificationPrefs(NotificationPrefs)`, the space's authority's own, at `self`, in only-me, and refused anywhere else or by anyone else. `newPosts` is kept as written, at most 64 bytes. There's no hidden-URI rule, and unknown fields are ignored, so a field a reader doesn't recognise never makes it drop the record. `NEW_POSTS_OFF`, `NEW_POSTS_GROUPS` and `NEW_POSTS_ALL`.
- `umbrae::notify`:
  - `NewPosts` (`parse`, `from_prefs`, `as_str`), with an unknown value read as `Off`, and `NewPosts::covers(space)`: a group or `followers` for `Groups`, community spaces as well for `All`, never only-me, the profile, the block space, `everyone`, a list space or a private space;
  - `prefs_since_ms`: `updatedAt`, else `createdAt`;
  - `PrefsHistory`, the versions an app has seen: a post notifies under the level in effect at its time, `sort_at(createdAt, firstSeen)`. A version takes effect at its boundary when that lies between the app's sighting of the version before it and its own sighting, and otherwise at its own sighting. So nothing from before the choice is notified, a stale or future boundary is held to what the app saw, and a change never erases earlier notifications;
  - `new_post_shown`: a top-level post, not the account's own, in a space the level covers, not muted by a mute the app holds, and shown to the account by `can_view_record` now, so access, blocks either way, takedowns and active authors are checked at read time.
- Interop coverage on both PDSes: the record at `self` in Alice's only-me syncs on her delegation, validates and reads as `groups`. Bob's write into her only-me, her copy in her group and one at a TID are each refused at the PDS or synced as invalid, and never read as a choice.

### Changed
- Docs: hidden-posts.md has new-post notifications: the levels, which spaces each reaches, the serving app's rules, the boundary and its history, and the known limits (`all` reaches only the communities the serving app manages). The only-me scope row in clients-and-apps.md names the collection; the all-of-Umbrae rows already cover it. communities.md, accounts.md and private-accounts.md say where it's read and that private notifications are unchanged. Lexicons are republished with this release.

## 0.10.12 - 2026-11-30

### Changed
- `tools.umbrae.private.listNotifications` and `getUnreadCount`: an app that holds the caller's mute subscriptions may leave muted accounts out, in both alike, so the unread count matches what the client shows. Description text only.

## 0.10.11 - 2026-11-30

Notifications for private accounts. In-boundary replies, likes, reposts, quotes and mentions never reach a public AppView, so the serving app reports them itself, with follow requests and approvals, mirroring `app.bsky.notification`.

### Added
- `tools.umbrae.private.listNotifications {limit?, cursor?, reasons?}` (`PRIVATE_LIST_NOTIFICATIONS`) → `{notifications: [#notification], cursor?, seenAt?}`, newest first. `#notification` is `{uri?, cid?, author {did}, reason, reasonSubject?, record?, isRead, indexedAt}`:
  - **Record-based reasons** (`mention`, `reply`, `quote`, `like`, `repost`) carry `uri`, `cid` and the raw `record`. Each goes only to an account that `getRecords` would show the record to now, under its space's rules. So a mention notifies only accounts the space's owner admits.
  - **`follow-request`** goes to the owner, with the requester as `author`. **`follow-approved`** goes to the follower once its request is approved, with the owner as `author`. Neither carries a `uri`, `cid` or `record`.
  - **One notification per record and recipient:** `reply` (to the parent's and the root's authors) over `quote` over `mention`.
  - **`reasonSubject`** gives where the subject lives now, an owner's post that moved back out included.
  - **Live checks on every page:** rules, blocks either way, takedowns and inactive authors. An account that loses access loses every notification from that space.
  - **Order:** by `(indexedAt, uri or author)`. `indexedAt` is `sort_at(createdAt, firstSeen)`, so moving a history in brings nothing up as new.
  - **Cursor:** only a position, present exactly on a full page.
- `tools.umbrae.private.getUnreadCount` (`PRIVATE_GET_UNREAD_COUNT`) → `{count}`, and `tools.umbrae.private.updateSeen {seenAt}` (`PRIVATE_UPDATE_SEEN`) → `{}`. `seenAt` only moves forward and never past the app's clock.
- **Read or unread** is decided by the app's own clock: a notification is unread when the app first saw it after `seenAt` and its `createdAt` is less than an hour before `seenAt`. So a record that syncs late stays unread.
- `umbrae::private`: `NotifyReason`, `NotifyTarget`, `notify_targets`, `mentions`, `current_subject`, `notification_shown`, `follow_request_shown`, `follow_approved_shown`, `is_read`, `NOTIFY_READ_GRACE_MS`, `advance_seen` and `parse_datetime_ms`.
- Interop coverage on both PDSes, at the stand-in app, from its own syncs, follow rows and public-graph index:
  - Erin, approved after asking, gets one `follow-approved` from Alice; Bob, approved unasked earlier, gets none;
  - Alice's post mentioning Erin (admitted) and Carol (not) notifies Erin alone, though the held post names Carol;
  - her reply to Erin's reply, and her like of it, reach Erin with `reasonSubject` her reply. Bob, who lost access, gets nothing for Alice's held reply to him;
  - `updateSeen` refuses a non-datetime, doesn't move back, and zeroes the count;
  - a post dated before `seenAt` but synced after it stays unread;
  - pages of 1 join to the whole, and `reasons` filters;
  - Carol's request reaches Alice and goes once approved. Carol then gets `follow-approved` and the earlier mention, and loses both when the approval goes;
  - Erin's public block of Alice empties her notifications until lifted;
  - after Alice goes public, an in-space reply naming her post's old `at:space` address still notifies her, with the post's public form.

### Changed
- Docs: private-accounts.md has notifications: who gets each reason, the live check, read and `seenAt`, order and cursor, which apps a client polls, and the client's part. Lexicons are republished with this release.

## 0.10.10 - 2026-11-30

Private posts in a Following feed. With one call per serving app, a client can show the private accounts the caller follows, instead of reading each account's declaration and calling `listRecords` once per account.

### Added
- `tools.umbrae.private.getAdmitting {actors}` (`PRIVATE_GET_ADMITTING`, 1 to 100 DIDs) → `{admitting}`: the accounts private at this app for which `getAccess` would answer `owner` or `allowed`, in the order asked, without duplicates. An account left out could be public, not served here, outside the rules, `requested` or `blocked`, and nothing tells these apart.
- `tools.umbrae.private.getTimeline {limit?, cursor?}` (`PRIVATE_GET_TIMELINE`) → `{items: [{record, sortAt}], cursor?}`, newest first, with `getRecords`' `#record`:
  - **What's in it:** posts and reposts in any private space the app serves, by the accounts that feed the caller. Each item must be shown to the caller by `private_read`. A repost is left out when its subject is a post here the caller can't see, or a public post whose author has a block with the caller that the app knows of.
  - **Who feeds it:** the caller itself, and the private accounts that admit it and that it follows, as an approved follower or with a public follow. Another rule admitting the caller isn't enough.
  - **Order:** by `(sortAt, uri)`, descending.
  - **Cursor:** only the last item's position, present exactly on a full page.
- `umbrae::private::feeds`, `private_following` (0.10.7's `following`, false for the owner), `sort_at(createdAt, first_seen_ms)` (the earlier of `createdAt` and the app's wall-clock first sighting, so a future-dated record doesn't jump to the top) and `datetime_ms`.
- Interop coverage on both PDSes, at the stand-in app, from its own syncs and a public-graph index it reads from the PDS:
  - an approved follower's timeline holds the owner's posts and reposts newest first, and the owner's own timeline matches it;
  - a post dated now sits above a future-dated one seen a second earlier, and a moved old post sits at its `createdAt`;
  - a valid repost of a reply whose author no longer passes is left out;
  - pages of 3 join to the whole, and a malformed cursor and limits 0 and 101 are refused;
  - an account admitted only by `#following` is in `getAdmitting` but gets an empty timeline until it follows publicly;
  - a public block of a repost's subject author drops only that repost;
  - a public block of the owner, or the owner's hidden block, empties both `getAdmitting` and the timeline;
  - `getAdmitting` keeps the order asked and drops duplicates, and 0 or 101 actors are refused.

### Changed
- Docs: private-accounts.md has the timeline: who feeds it, which records, blocks and mutes (the client applies mutes and the viewer's own hidden blocks), order and cursor. Lexicons are republished with this release.

## 0.10.9 - 2026-11-29

### Fixed
- `SpaceState::from_authority_records` gave only-me and block spaces no policy, so `can_view_space` refused even their owner. A personalspace policy has no `publishPolicy`, so hosts never publish it as a `com.atproto.space.policy` record. The reference PDS sets it at `createSpace` and serves it only from `getSpace`. A `tools.umbrae.space` keyed `self` or `blocks` with no policy record now reads as the personal policy, which is the strictest one, and any member records are dropped.
- Interop now checks that only-me has no published policy record and still reads as personal.

## 0.10.8 - 2026-11-29

Hidden-block notices. A hidden-blocked account is told it's blocked, exactly as with a public block, and only it learns so: the block stays out of the public repo, and third parties see nothing new. In 0.10.4, a hidden block showed no notice.

### Added
- `tools.umbrae.community.defs#blockedPost` (`BLOCKED_POST`) and `#blockedAuthor`: `{uri, blocked: true, author: {did, viewer: {blockedBy?, blocking?}}}`, mirroring `app.bsky.feed.defs#blockedPost`, with `uri` a plain string (an `at:space` URI). Serving apps show it for a hidden post where a block either way between the viewer and the author, public or hidden, a list block or a block-action subscription, is the only thing hiding it; otherwise the placeholder, as before, so a block never reveals that a removed author is behind it.
- `tools.umbrae.actor.getRelationships {actors}` (`ACTOR_GET_RELATIONSHIPS`, 1 to 25 DIDs), at a serving app with service auth (`iss` the viewer): `{relationships: [{did, blockedBy, blocking}]}`, hidden blocks only, from the block spaces the app holds, false where it holds none. `umbrae::access::hidden_relationship` and `HiddenRelationship` compute it.
- `umbrae::private::private_read` and `PrivateRead` (`Shown`, `Blocked`, `NotFound`; `#[non_exhaustive]`): what the private read surface answers for a held record. `Blocked` only when lifting the block between the viewer and the record's author alone would show it.
- `getAccess` and `unfollow`: `state` gains the known value `blocked`, for a caller the account hidden-blocks, ahead of any request; `requested` is answered only for a real pending request.
- `requestFollow`: the error `BlockedByActor` for a hidden-blocked caller, which stores nothing. `NotAllowed` stays for other blocks.
- The private read surface: `getRecords` items may be `tools.umbrae.community.defs#blockedPost`; `listInteractions` output gains optional `blocked`, the notices for replies and quotes in the page; `listRecords` gains the errors `BlockedActor` and `BlockedByActor`, as `app.bsky.feed.getAuthorFeed`.
- Interop coverage on both PDSes: hidden-blocked Dave's follow request refused with `BlockedByActor`, storing nothing, and `getAccess` answering `blocked`; his unfollow recorded and answered `blocked`; Alice's synced post the block notice for Dave, not found for Carol, outside the rules; `getRelationships` from the synced block space both ways (Dave `blockedBy`, Alice `blocking`), nothing for a third party, and 0 or 26 actors refused; at the community app, Bob's referenced reply the block notice for Dan, hidden-blocked, and the post for Eve.

### Changed
- `referenced_post` answers `Blocked` for a hidden block too, with the context that folds hidden blocks in; apps no longer show it as `Unavailable`. The access docs and `registerBlocks`' description say so.
- `getAccess`, `unfollow`, `requestFollow`, `getRecords`, `listRecords` and `listInteractions` descriptions describe the notices. Lexicons are republished with this release.
- Docs: accounts.md has notices and `getRelationships` in place of "no block notice"; hidden-posts.md has block notices; communities.md the notice beside the placeholder and at a community app; private-accounts.md `blocked`, `BlockedByActor` and the read surface's notices.

## 0.10.7 - 2026-11-29

A follower of a private account can unfollow. The approval stays the owner's record; the serving app records the unfollow, and until the follower requests again none of the owner's approvals of it count.

### Added
- `tools.umbrae.private.unfollow {actor}` (`PRIVATE_UNFOLLOW`), at the serving app with service auth, like `requestFollow`. Accepted from any caller, blocked or not. It records the unfollow, drops a pending request and answers the caller's new state.
- `umbrae::private::Unfollowed` (`Standing`, or `Requested(order)`; `#[non_exhaustive]`), `approved_followers_since(space, records, unfollows)` and `departed_approvals(space, records, unfollows)`. An unfollow stands until the account requests again; then only approvals the app first saw after that request count. Every comparison uses the app's own order of events, never `createdAt` or a record key, and an approval with no sighting fails closed. `approved_followers` is unchanged.
- `listRequests` output: optional `departures`, `[{did, approvals: [rkey]}]`, the owner's approvals that no longer count. The owner's client deletes exactly those keys and shows no notice. A listed key never counts again.
- `getAccess` and `requestFollow` output: optional `following`, true only for an allowed caller that passes `#approvedFollowers`. Clients show "Following" and "Unfollow" only then.
- Interop coverage on both PDSes: Erin approved, then unfollowing (the approval still synced, her write refused), approved again unasked (it doesn't count), asking again and withdrawing, approved anew (it counts), and the owner's client deleting exactly the departures' keys, the new approval surviving; a hidden-blocked account's unfollow recorded and listed as a departure, though its request never is.

### Changed
- `requestFollow` takes a request from any caller that isn't following, even one the owner's other rules admit. Its description names approval records, not the followers space.
- Docs: private-accounts.md has unfollowing, departures and `following`. Lexicons are republished with this release.

## 0.10.6 - 2026-11-28

0.10.2 to 0.10.5 were not released separately.

Starter packs, reference lists and opt-outs, and `via` on hidden follows. With this release every upstream record type in scope has an Umbrae equivalent or a reason it has none: the parity map has no gaps left.

### Added
- `tools.umbrae.list`'s `purpose` gains `reference` (`Purpose::Reference`): a list of actors used only for reference, as in a starter pack, never applied as moderation or read as a feed. It extends the lexicon's enum, so 0.10.5 readers refuse such a list, which fails closed.
- `tools.umbrae.starterpack` (`STARTERPACK`, `Starterpack`, `Record::Starterpack`): by the authority of a group, followers, own community or everyone space, at a TID; `name` up to 50 graphemes, `description`, `descriptionFacets`, `list` (the TID key of a list in the same repo and space) and up to 3 `feeds`, each a generator in the pack's own space, or in a community a generator or `tools.umbrae.feed` of the same community.
- `tools.umbrae.listOptOut` (`LIST_OPT_OUT`, `ListOptOut`, `Record::ListOptOut`): naming a list in its own space, or in a community in any space of it, and in a community only in the opter's own space.
- `umbrae::list::starterpack_accounts`: the accounts a pack shows a viewer who may see its list, for a reference or curate list it names in its own repo and space, without the reference list's opters who are on the list and may see it.
- `tools.umbrae.follow#via`: the starter pack a hidden follow came from, a `tools.umbrae.starterpack` by its `at:space` URI or a public `app.bsky.graph.starterpack`. Checked, not returned (`Follow` is exhaustive). A public follow from a hidden pack carries none, and the leak check refuses one that does.
- Interop coverage on both PDSes: a pack, its reference list and items, a generator and a member's opt-out written to a group and synced back valid for another member, the pack showing that member and leaving out the opter; a hidden follow with `via` naming the pack synced back valid from only-me; a public follow carrying that `via` refused by the leak check.

### Changed
- `tools.umbrae.space` declares `tools.umbrae.starterpack` and `tools.umbrae.listOptOut`. Lexicons are republished with this release, before clients ask for the new scopes.
- `parity.json`: `app.bsky.graph.starterpack` and `app.bsky.graph.referencelistoptout` are covered, and the list's `#referencelist` and the follow's `via` no longer listed as gaps. 21 covered, 4 not applicable.
- Docs: lists.md has the reference purpose, starter packs and opt-outs; accounts.md `via` on hidden follows; communities.md starter packs in community spaces; clients-and-apps.md the scopes.

## 0.10.5 - 2026-11-28

Hidden verifications and hidden feed generators, written by an audience space's authority for its audience.

### Added
- Hidden verification: native `app.bsky.graph.verification` (`BSKY_VERIFICATION`) in a group, followers, own community or everyone space, by its authority, at a TID, returned as `Record::Verification` (`Verification`). The subject is a DID other than the authority's, with a handle and display name, as upstream. Anyone else's in the space is refused. A reader treats it as a verification only from a verifier it trusts and while the subject's public handle and display name match; otherwise as a plain vouch to the audience.
- Hidden feed generators: `tools.umbrae.feedGenerator` (`FEED_GENERATOR`, `FeedGenerator`, `Record::FeedGenerator`) in the same spaces, by the authority, naming a `did#serviceId` `service`, with upstream's display name, description, facets, avatar (png, jpeg or webp), content mode and self-labels. `acceptsInteractions` is left out.
- `tools.umbrae.feed.getFeedSkeleton {feed, cursor?, limit?}` (`FEED_GET_SKELETON`), served by the generator's service through `atproto-proxy`: only for a viewer who may see the generator (`UnknownFeed` otherwise), listing only posts the viewer may see, honoring each author's public content-visibility declaration. Its NSID authority is `feed.umbrae.tools`.
- `umbrae::community::generator_service_ok(generator, state)`: the community's app in a community space, the published policy's `managingApp` in an everyone space, any service ref in a group or followers space; nothing else.
- Interop coverage on both PDSes: a native verification in a group passing the PDS's validation and syncing back valid for a member, visible to the member and not to an outsider, a bad handle refused by the PDS, and a member's own verification in the group refused by Umbrae; two generators in a writer's community space written without asking the app, synced by the stand-in community app with its attestation, the one naming the app accepted by `generator_service_ok` and the one naming another service refused.

### Changed
- `tools.umbrae.space` declares `app.bsky.graph.verification` and `tools.umbrae.feedGenerator`. Lexicons are republished with this release, before clients ask for the new scopes.
- `parity.json`: `app.bsky.graph.verification` and `app.bsky.feed.generator` are covered.
- Docs: hidden-posts.md has verifications and generators; communities.md says `tools.umbrae.feed` is author-driven while a generator's ranking is its service's; clients-and-apps.md has the scopes and the `feed.umbrae.tools` authority.

## 0.10.4 - 2026-11-28

Hidden blocks and the hidden status. A hidden block locks the blocked account out of the owner's hidden posts and groups, its private account, and its profile and status, without broadcasting the block.

### Added
- The block space: `tools.umbrae.space` at key `blocks` (`BLOCKS_SKEY`, `blocks_space`), with the personalspace policy, which `check_policy` accepts there and nothing else. It holds native `app.bsky.graph.block` records (`BSKY_BLOCK`) at TIDs, by the owner, with a subject other than the owner, returned as `Record::Block` (`Block`). Any other Umbrae record there is refused.
- `umbrae::access::hidden_blocks(space, records)`: the owner's valid blocks' subjects. Apps that gate the owner's hidden content fold them into `ViewContext::blocked`, so every rule that denies on a block denies, `can_view_private` and the private app's `checkAccess` `write` included. No trait gains a method. The access docs say how to keep a hidden block from ever showing as a block notice.
- `tools.umbrae.community.registerBlocks {key, delegationToken}` (`COMMUNITY_REGISTER_BLOCKS`): a member hands a community app its block list; the app syncs it with its attestation, answers `NotAllowed` to non-members, and on `BlocksNotFound` drops the list it held.
- The hidden status: native `app.bsky.actor.status` (`BSKY_STATUS`) at `self` in the profile space, by the owner, returned as `Record::Status` (`Status`). Its embed is `app.bsky.embed.external` only, with an https link, and its thumb an image; the PDS takes any embed, so that rule is Umbrae's. `STATUS_LIVE` is the one value shown.
- `umbrae::profile::can_view_status`, exactly where `can_view_profile` passes, while the status is current (`createdAt` plus `durationMinutes`, or the reader's own limit), and `can_view_status_blob` for its thumb. `can_view_profile_blob` is unchanged.
- `tools.umbrae.actor.getProfile` may return `status`; `getProfileBlob` serves a current status's thumb.
- Interop coverage on both PDSes: the block space created with the personalspace policy; the PDS's native block validation, and Umbrae's refusal on sync of what `validate: false` and an owner-subject block let through; an app's sync of the block space on the owner's delegation with `hidden_blocks` giving the blocked account, and the blocked account's own delegation refused; a status whose images embed the PDS takes and Umbrae refuses, a TID key the PDS refuses, and the external status shown to an admitted viewer during its hour and not after; only-me read by an app on the owner's delegation; a blocked group member removed by the owner's client and then refused a credential; the stand-in private app answering no `write` for a hidden-blocked approved account, which stays out of the writer set, with `getAccess` answering `requested`; the stand-in community app taking `registerBlocks` with no `checkAccess`, hiding the owner's reply from the blocked reader, refusing a non-member, and dropping the list on `BlocksNotFound` after the block space is deleted.

### Changed
- `tools.umbrae.space` declares `app.bsky.graph.block` and `app.bsky.actor.status`, and its description gives the `blocks` key and the status beside the profile. Lexicons are republished with this release, before clients ask for the new scopes.
- `parity.json`: `app.bsky.graph.block` and `app.bsky.actor.status` are covered.
- Docs: accounts.md has the hidden status and hidden blocks; communities.md has the status in the profile space, `registerBlocks`, and the corrected reason a profile never lives in only-me (only-me is delegated only to the owner's own serving app); lists.md the same correction; private-accounts.md how hidden blocks deny and follow requests from hidden-blocked accounts; clients-and-apps.md the block-space and status scopes.

## 0.10.3 - 2026-11-28

The remaining upstream fields on existing records: self-labels and tags on hidden posts, facets and self-labels on lists, a pinned post and self-labels on the hidden profile, and subscriptions to public mod lists.

### Added
- `tools.umbrae.post` lists `labels` (`com.atproto.label.defs#selfLabels`, at most 10 values of at most 128 bytes) and `tags` (at most 8, of at most 64 graphemes), as upstream. `Post::labels` and `Post::tags` return them. Neither may name a hidden record. Posts already carrying them passed as unknown fields; malformed ones are now refused.
- `tools.umbrae.list` lists `descriptionFacets` and `labels`, as upstream. They're checked, not returned, since `List` is exhaustive.
- `tools.umbrae.profile#pinnedPost`, a strong ref to a public `app.bsky.feed.post`, to the owner's `tools.umbrae.post` in one of its own spaces, or to the owner's `app.bsky.feed.post` in its private space (either form); anything else refuses the profile. `Profile::pinned_post` returns it. `umbrae::profile::can_view_pinned_post` and `PinnedState` show it only to a viewer who may see that post.
- `tools.umbrae.profile#labels` (`Profile::labels`).
- `tools.umbrae.listSubscription` may name a public `app.bsky.graph.list`. `umbrae::list::public_list_action` resolves it from the purpose the client reads off the public list: `#modlist` applies the strongest `action`, any other purpose nothing. `can_view_list_subscription` shows such a subscription to its owner. 0.10.2 readers drop it, which fails closed.
- Interop coverage on both PDSes: a hidden post's labels and tags synced back and validated by a member, and a member's post with nine tags, which the PDS took, refused; the profile's `pinnedPost` and labels synced back, the pinned group post shown to a group member and not to a viewer who sees the profile as everyone; a list with facets and labels, and a block subscription to a public mod list written to the public repo, synced from only-me, with the purpose read off the public record resolving to block.

### Changed
- Lexicons are republished with this release.
- `parity.json`: the profile, post, list and listblock entries no longer list these fields as gaps.
- Docs: hidden-posts.md has self-labels and tags; accounts.md the pinned post, labels and why links stay inline; lists.md public mod-list subscriptions, and that list blocks apply only in the subscriber's client.

## 0.10.2 - 2026-11-28

Lexicon parity: every upstream atproto record type now has an entry saying how Umbrae covers it, and CI fails when upstream changes one or adds one.

### Added
- `umbrae-lexicons/parity.json`, the parity map: each of the 25 record types of bluesky-social/atproto and bluesky-social/bsky, and of the spaces alpha, is `covered` (its Umbrae equivalents, `tools.umbrae.*` or native, by space type), a `gap` with its plan, or `n/a` with a reason, with the upstream fields Umbrae leaves out or diverges on. Today: 15 covered, 6 gaps (status, feed generator, block, reference-list opt-out, starter pack, verification), 4 not applicable (content-visibility and notification declarations, the chat declaration, lexicon schemas). Third-party record types the reference PDS bundles are listed as out of scope.
- `umbrae-lexicons/upstream/`, a snapshot of every upstream record type with each definition it reaches by `ref` or `union`, and the spaces records as the reference image's generated `.defs.js` files with their imports. `SOURCES.json` names the commits and image they came from.
- `tests/parity.rs`, run by `scripts/ci.sh`: it fails on an unmapped or stale record type, a record whose reference closure changed since it was reviewed (a canonical hash, so line endings, indentation and key order never trip it), an incomplete snapshot, a malformed entry, an equivalent that isn't a real Umbrae record or isn't declared by its space type, and a space type declaring a native record the map doesn't list there, or both it and its `tools.umbrae.*` twin. Fixture snapshots show each failure fires, and that a change to a shared definition trips every record reaching it and no other.
- `scripts/refresh-upstream-lexicons.sh [atproto-ref] [bsky-ref]` and the `refresh_upstream` example: sparse clones of both repositories and a `docker cp` of the reference image's lexicons, rewritten into the snapshot, with the record types added, removed and changed printed.

### Changed
- `tools.umbrae.private` declares `com.atproto.label.record` among its collections, as private spaces already honor in-space labels. Declared collections only fill in a bare `space:tools.umbrae.private` scope, and Umbrae's scopes name theirs, so no grant changes. Lexicons are republished with this release.
- Docs: clients-and-apps.md has a Lexicon parity section (the map, the snapshot, the check, the refresh, and when an equivalent is native); private-accounts.md lists the label collection.

## 0.10.1 - 2026-11-28

Hidden posts and interactions accept two upstream additions that were being dropped: gallery embeds, and `via` on likes and reposts.

### Fixed
- `validate_record` accepts `app.bsky.embed.gallery` as a post's embed and as recordWithMedia's media, as upstream: at most 20 items, each `#image` with an `image/*` blob of at most 2 MB, alt text and an aspect ratio of positive integers. Item types newer than `#image` pass, as the union is open. As with every embed, no hidden URI may appear in it. Gallery posts in Umbrae spaces were refused before.
- `via` on `tools.umbrae.like` and `tools.umbrae.repost`, as on `app.bsky.feed.like` and `app.bsky.feed.repost`: a strong ref to a public record, or to a `tools.umbrae.repost` in the record's own space (in a community, any space of the same type and key, like the subject). Any other hidden `via` still refuses the record, and so does a `via` that isn't a strong ref. Likes and reposts with `via` were refused before. `Like` and `Repost` are unchanged: `via` is checked, not returned.
- `validate_private_record` checks `via` on native likes and reposts the same way: a strong ref, and a hidden one is an `app.bsky.feed.repost` in the private space.

### Changed
- `tools.umbrae.post`'s embed union lists `app.bsky.embed.gallery`; `tools.umbrae.like` and `tools.umbrae.repost` gain `via`. Lexicons are republished with this release.
- Docs: hidden-posts.md and private-accounts.md give the gallery and `via` rules.
- Interop coverage on both PDSes: a gallery post and a quote with gallery media in a group, with a like and a repost through a member's repost, all validated by a member's sync, and a like whose `via` names another group's repost refused by it; a native gallery post in a private space, written with the PDS's schema validation on, validated as a private post.

## 0.10.0 - 2026-11-28

Lists are moderation lists or curation lists, as on public lists: whoever applies a mod list chooses mute or block, in their own subscription. Lists can have a picture that only their readers see, and sharing a list with a community works through the community's app. Image fields accept webp.

### Changed
- **Breaking:** `List` gains `avatar: Option<BlobRef>`. Its fields are public and it's exhaustive, so code building it literally needs the field.
- `tools.umbrae.list`'s `purpose` is `mod` or `curate` for new lists. Legacy `block` and `mute` still validate, as mod lists with that default action (`Purpose::Mod` is new; `Purpose::is_mod`, `Purpose::legacy_default`). A legacy list keeps its purpose on edit. 0.9.1 readers refuse a `mod` list, so update every client.
- `tools.umbrae.listSubscription` may also name a shared list's `self` record (`tools.umbrae.listSpace`, by its authority). Subscribing still doesn't make anyone a member.
- Image blobs accept `image/webp` alongside png and jpeg, everywhere Umbrae restricts an image: the list avatar, the profile's avatar, banner and link icons, the feed avatar, and the labeler profile's avatar and banner. Sizes are unchanged. Lexicons are republished with this release.
- Docs: lists.md covers purposes, pictures and applying a mod list; communities.md covers sharing a list with a community, and the owner's own list after a removal.

### Added
- `tools.umbrae.list#avatar`: png, jpeg or webp, at most 1 MB, read through the list's space `getBlob` by its readers and never publicly.
- `tools.umbrae.listSubscription#action`, `mute` or `block` (`ListSubscription::action`, `ListAction`). Any other value refuses the subscription. The owner applies their own list with one too.
- `umbrae::list::list_action`: how a viewer applies a list. A curate list applies nothing; a mod list, the strongest `action` among the viewer's subscriptions to it, and nothing without one; a legacy list, its default for subscriptions without an `action`, and for its owner and its list-space members with no subscription. Subscriptions match by URI, ignoring the CID.
- Interop coverage on both PDSes: a mod list with a picture in only-me, applied by the owner's own subscription; a shared list's picture read by a subscriber's credential, who mutes with it through a subscription to its `self`, and a non-subscriber refused; space `getBlob` scoped to its space; public `getBlob` refusing every picture; a writer's community list, entry and picture synced by the app with its own attestation, with no `checkAccess` on the writes, and a member's subscription applying it; a reader's list never served; after the owner's removal, the subscription granting nothing.

## 0.9.1 - 2026-11-28

Private accounts keep their approved followers in the private space, so the serving app sees approvals and removals while the owner is offline, and approved followers no longer see each other.

### Added
- `tools.umbrae.private.approval`: the owner's approval of one follower, `{subject, createdAt}` at a TID, in the owner's private space (`PRIVATE_APPROVAL`). `validate_private_record` returns it as `PrivateRecord::Approval` (`Approval`): only the owner's count, and the subject is a DID other than the owner's. `umbrae-sync` returns it as `Checked::Private`.
- `approved_followers(space, records)`: the subjects of the owner's valid approvals. Others' approvals, which a writer who passes the rules can put in the space, count for nothing; several approvals of one account keep it approved until the last is deleted.
- The rules' optional `approvalsInSpace` (`Rules::approvals_in_space`): set once an account made private under 0.8.1 has copied its followers-space members into approvals, and from the start by accounts going private now. A non-boolean refuses the rules record.
- Interop coverage on both PDSes: the owner's approval asks the app nothing; a notification reaches the app, whose own attestation sync reads it with no delegation, and the approved account passes; an approval by an account that doesn't pass isn't tracked, and one by an account that does is tracked but grants nothing; deleting the approval notifies the app and its next sync drops the follower; neither approvals nor the rules are ever shown.

### Changed
- `#approvedFollowers` means the accounts the owner approved in the private space, not members of its followers space. The serving app needs no followers-space grant or delegation for private accounts; register syncs only the private space.
- `tools.umbrae.private` declares `tools.umbrae.private.approval` among its collections, and the owner's scope adds `collection=tools.umbrae.private.approval`. Lexicons are republished with this release, before clients ask for the new scope. `PRIVATE_COLLECTIONS` is unchanged.
- Docs: approving with an approval record; the migration for accounts made private under 0.8.1, the serving app upgrading first; the read surface serves only the native collections, never the rules or approvals; approvals stay in the space on going public.

## 0.9.0 - 2026-11-27

Spaces compatibility: Umbrae reads and writes the spec's in-space labels, honors `!takedown`, and runs its interop suite against a second PDS.

### Changed
- **Breaking:** `SpaceState` gains `label_writers`, the accounts whose in-space labels may count (never members), and `taken_down`, the records a `!takedown` hides. Its fields are public, so code building it literally needs both; `SpaceState::new` fills them empty.
- **Breaking:** `can_view_record` refuses a record in `taken_down`, for every viewer, its author included. Everything built on it follows: reposts, bookmarks, feeds, labels and `referenced_post`, which shows a taken-down post as unavailable.
- `tools.umbrae.space` declares `com.atproto.label.record` among its collections, and its description says whose labels count. Lexicons are republished with this release.
- `validate_record` checks a `com.atproto.label.record` in a `tools.umbrae.space` space, as `Record::SpaceLabel`.
- `umbrae-sync` retries a `RepoDeactivated` once with the account's DID document resolved afresh, as it does a failed MAC.
- Docs: a community app's `checkAccess` is asked for each write or delete notification from a repo other than the authority, not "never for writes"; it answers from memory. An everyone space's managing app answers `read` and `write` for the accounts it admits, whose replies, likes and reposts go into the post's space.

### Added
- In-space labels: `SPACE_LABEL`, `validate_space_label`, `SpaceLabel` and `SpaceLabelSubject`. The lexicon's constraints apply (`val` 1 to 128 bytes, datetimes, a TID key); a label naming anything but a record in its own space, or with `neg: true`, is ignored.
- `current_space_labels`: per `(writer, uri, cid, val)`, the latest by `cts`, then record key; expired and ignored labels drop, and a deleted record counts as never written.
- `is_label_writer`: a community's named labeler; an everyone space's writer set minus the authority; a group's or followers space's members with `write` (labelers are never listed there automatically, and one the owner adds is an ordinary member); in a private space, the accounts its app lists; nobody elsewhere. `can_view_space_label` and `can_view_space_repost_label` also need the reader's trust in that labeler and the viewer's right to see the post.
- `merge_label_homes`: labeler-space and in-space labels as one list, de-duplicated by `(src, uri, cid, val)`.
- `TAKEDOWN` and `apply_takedowns`: the authority's `!takedown` on a record in its space, and in a community space the named labeler's as the community's. Ignored in only-me, the profile, labeler spaces and shared lists. For other space types, `tools.umbrae.private` included, the serving app applies it per its spaces configuration, on by default.
- Rule 4a for community apps: `checkAccess` answers `{read: false, write: true}` for the community's named labeler with no `clientId`, so its labels enter the writer set; a managing app keeps a removed label writer's last-synced labels.
- `umbrae-sync`: `Checked::SpaceLabel`; `RepoChange::TakenDown`, with the keys `listRecords` still lists, when a host refuses a repo with `RecordsTakendown` (the cursor is kept); `list_records`; `host_changed` for an account that moved hosts; `missing_space`, `MissingSpace` and `MISSING_AFTER_MOVE` for a space answering `SpaceNotFound` after a move; `SyncError::is_space_deleted`, `is_records_takendown` and `is_repo_deactivated`. The daily resync drops cursors so every repo is fetched whole.
- Docs: labels in the subject's space and whose count; takedowns for spaces in general and for Umbrae spaces; blobs; moving to another PDS, the hidden profile's sticky copy fallback included; the community's takedown; the labeler's scope.
- The interop harness runs against atproto-crates' `atproto-pds` with `PDS_IMPL=crates`, built from a pinned commit by `scripts/build-atproto-pds.sh`, behind a TLS front. One table in `umbrae-interop` lists where the two PDSes answer differently: error names for an unauthenticated space read, a label record failing the lexicon or its key, another account's repo and `listWriters` with a session; a repo outside the writer set, which only the reference serves directly; and a legacy blob ref written with `validate: false`, which only atproto-pds accepts.
- Interop coverage, on both PDSes, against a stand-in managing app: rule 4a (the labeler's label write is asked about and answered write, it syncs and counts; its own credential request is refused); another writer's label write stays outside the writer set; the named labeler's `!takedown` hides a post with a placeholder; after `removeWriter` the app's kept labels still apply and the labeler's next write brings its repo back whole; deleting label records removes them; in an everyone space, a configured labeler's label counts where trusted and an untrusted replier's doesn't, and an admitted reply is tracked; a group owner's `!takedown` hides a member's reply and deleting it brings it back. On atproto-pds only: a host record takedown answers `RecordsTakendown`, the syncer drops only that record, and op replay from an older cursor still carries it (a known limit).

## 0.8.1 - 2026-11-27

### Added
- Private accounts: one switch makes a whole account permissioned, old posts included, with the boundary enforced by spaces. See [Private accounts](docs/design/private-accounts.md).
  - The private space: `tools.umbrae.private` at `self` (`private_space`, `PRIVATE_SPACE_TYPE`), with a published managed policy naming the owner's serving app, its only reader (`check_private_policy`). It holds native `app.bsky.feed.*` posts, reposts, likes, threadgates and postgates, so a move is an exact copy at the same key, and the owner's `tools.umbrae.private.rules`.
  - `validate_private_record`, `PrivateRecord` and `PrivatePost`: the owner's records may name public records and records in the space; another account's count only on the owner's thread; a space URI of any other space doesn't count. `umbrae-sync` returns them as `Checked::Private`.
  - The rules: `Rules` and `Rule` (`#approvedFollowers`, `#following`, `#mutuals`, `#list`), and `can_view_private` over a `PrivateInputs` trait, checked live and failing closed. `interaction_counts` hides others' interactions once their author stops passing.
  - Two forms of one record's URI: `private_uri` and `public_uri`.
  - Placement: interactions on a private-space record go into that space, and a private account's own writes into its own (`private_actor_space`).
  - Going public: `stays_private`, the records that stay, computed to a fixpoint, and `going_public_value`, which rewrites the owner's own references to the public form.
  - `tools.umbrae.private.declaration`, in the public repo, naming the serving app.
  - Methods at the serving app: `register`, `unregister`, `requestFollow`, `withdrawRequest`, `listRequests`, `getAccess`, and the read surface `listRecords`, `getRecords`, `listInteractions` and `getBlob`. `tools.umbrae.private.move`, an optional native move a PDS may serve. The `PRIVATE_*` constants, `PRIVATE_COLLECTIONS` and the `BSKY_*` collection names.
  - The private audience for the hidden profile: `#privateAudience` (`AUDIENCE_PRIVATE`, `Audience::Private`), served only by the private space's serving app through `AudienceSource::private_viewer`, which answers false by default.
  - OAuth scopes for the owner's private space, for acting in others', and for the serving app's followers-space access.
  - The serving app's moderators may see private accounts through its moderation paths.
- Interop coverage on the reference PDS against a stand-in serving app: a post with an image moves in one batch at the same rkey with the same CID; public `getRecord` and `sync.getBlob` refuse it once the last public use moves, and `listBlobs` leaves the blob out; the owner and the app read the post and blob; resuming looks up first and sends only creates and updates; a legacy blob ref is rewritten before the write; allowed and outside accounts' own delegations are refused; an allowed account's reply is tracked and an outsider's isn't, and after a loss of access the app filters it; going public restores the records and blob and keeps the space; with the app down the PDS fails closed; every `checkAccess` carries the owner as `iss`.

## 0.8.0 - 2026-11-27

### Changed
- **Breaking:** a community is a membership kept by a managing app, not an account. It's named by `CommunityRef {app, key}` (`tools.umbrae.community.defs#communityRef`): the app's `did#serviceId` and a key unique within it. There's no community account, repo or declaration. There is no migration from 0.7 communities.
- **Breaking:** each writer keeps their community records in their own space: `community_space(author, &ref)`, a `tools.umbrae.space` keyed `community_skey(ref)` (`c-` and 32 base32 characters of a SHA-256 over the ref), with a published managed policy naming the app. Only the authority's records count there.
- **Breaking:** the app is the only reader of community spaces. It answers `checkAccess` with nothing for any account, and with `read` only for its own attested client while the space's authority is a writer. Members read through the app, so a removal takes effect at its next request.
- **Breaking:** `SpaceState` gains `community`, the ref the app maps a community space to. A community space shows only with it set, a policy passing `check_community_policy`, and a writer authority. `is_writer` is authority-only there.
- **Breaking:** `reply_space`, `like_space`, `repost_space` and `quote_space` take the actor, return a `Result`, and send a reply, like, repost or quote of a community post into the actor's own space for that community.
- **Breaking:** validation accepts, in a community space, references to any space of the same type and key: reply roots and parents, like and repost subjects, quoted posts, `Post.feeds`, threadgate `hiddenReplies` and postgate `detachedEmbeddingUris`. Elsewhere the same-space rules stand.
- **Breaking:** `can_view_repost` and `can_view_repost_label` take the repost's and the subject's space states; `can_view_feed_post` takes the post's and the feed's. In a community, both spaces must be one community (`in_same_community`), so a lookalike naming another app fails.
- **Breaking:** `Audience::Community` holds a `CommunityRef`, and `#communityAudience` is `{community}`. Only the community's app serves it, through `AudienceSource::community_member`, which answers `None` by default and for communities an app doesn't keep.
- **Breaking:** `tools.umbrae.community.*` methods take `key` in place of the community DID. `getCommunity` returns the ref, `listed`, `labeler`, `appClientId` and `viewer.moderator`; roles are `reader` and `writer`; `invite` takes an optional `role`.
- `check_policy` and `is_managed` treat `c-` keys as managed.
- The managed labeler space names the community's app, which answers nothing for accounts and serves labels through its own views.

### Added
- `CommunityRef`, `community_skey`, `is_community_skey`, `is_community_space`, `check_community_policy` and `in_same_community`.
- `tools.umbrae.community.listMyCommunities`, `registerSpace` (the app syncs a writer's new space at once) and `registerProfile {key, delegationToken}` (the app syncs the caller's profile space for its community audiences). `COMMUNITY_LIST_MINE`, `COMMUNITY_REGISTER_SPACE`, `COMMUNITY_REGISTER_PROFILE` and `COMMUNITY_DEFS`.
- Placeholders: `tools.umbrae.community.defs#unavailablePost` (`UNAVAILABLE_POST`) and `referenced_post`, which answers `Visible`, `Blocked` or `Unavailable` for a post a thread refers to. A reply stays visible when its parent doesn't, and a removal looks like a deletion.
- `Role`, a member's role in a community.
- Rules for gates and reply rules in communities, records outside a community that name records in it, and handing a profile to a community app, in the design docs. The profile scope gains `manage=update`, for adding a community app to `allowedApps`.
- Interop coverage on the reference PDS against a stand-in app: writes in one's own space ask the app nothing; the app's attested sync and notifications; refused unattested, foreign, forged and replayed attestations; no credential for any member's, reader's or outsider's delegation; removal withdrawing the app's registration and leaving placeholders; a lookalike failing the policy check; a profile space limited by `allowedApps`; and failing closed.

### Removed
- **Breaking:** `COMMUNITY_SKEY`, `tools.umbrae.community.declaration`, `CommunityDeclaration`, `validate_community_declaration` and `COMMUNITY_DECLARATION`.
- **Breaking:** the legacy profile copy by a member in a community space. Legacy copies are the owner's own, in its followers, group or everyone space, and `profile_for_viewer` no longer ranks community copies.

## 0.7.4 - 2026-11-27

### Fixed
- `can_view_profile` showed a profile whose profile space failed `check_policy`: one with an unpublished member list (a member the reader can't see reads it directly), public read, or a managed policy. Now such a space shows the profile to nobody, the owner included.

### Added
- `tools.umbrae.actor.getProfile` and `tools.umbrae.actor.getProfileBlob`: how a viewer reads a hidden profile and its blobs through their serving app, with service auth and `atproto-proxy`. `ProfileNotFound` answers alike for none, not allowed and not held. `ACTOR_GET_PROFILE` and `ACTOR_GET_PROFILE_BLOB`.
- Keeping the serving app current: after every write to the profile space, the owner's client hands the serving app a fresh delegation, or the app fetches its own with read scope on the profile space.
- Hidden profiles reach moderation the same way as hidden posts, with the audiences they're shown to.
- OAuth scopes for writing the profile and for a serving app that fetches profile delegations itself.
- Interop coverage: a non-owner's delegation for a profile space is refused as `SpaceNotFound`; deleting a legacy copy keeps the shared avatar in the profile space and off the public side; profile spaces with an unpublished member list, or public read, show to nobody.

### Changed
- Migration from copies: list only the audiences whose copy matches the newest content, carry nothing over from a copy that differs, and let the owner confirm before the copies are deleted. 0.7.3 merged pictures across copies, which could show one audience's face to another.
- Readers ignore legacy copies once the owner has, or has deleted, a profile space, not just while a record exists, so deleting the record doesn't bring the copies back.
- Clients editing a profile keep audience entries they don't recognise.

## 0.7.3 - 2026-11-27

### Added
- One hidden profile for every audience, so an edit reaches every audience at once:
  - `tools.umbrae.profile` lives at `self` in the owner's profile space: the key `profile` (`profile_space`, `PROFILE_SKEY`), the group policy, and no members;
  - the record lists its `audiences`: followers, one of the owner's groups, a community the owner is in, or everyone the serving app admits;
  - the serving app reads it on the owner's delegation, and shows it and its blobs to anyone in a listed audience (`can_view_profile`, `can_view_profile_blob`, `AudienceSource`). A profile space with members shows the profile to nobody.
- `Audience`, `Profile::audiences`, `Profile::blobs`, `MAX_PROFILE_AUDIENCES`, and the `AUDIENCE_*` types.
- Interop coverage of a profile space on the reference PDS: only the owner's delegation reads it, and a follower sees the profile and its avatar.

### Deprecated
- Per-audience profile copies (0.7.0 to 0.7.2) are legacy. Read them with `profile_for_viewer` only while the owner has no profile-space record. On the next save a client writes the one record and deletes the copies.

## 0.7.2 - 2026-11-26

### Added
- `tools.umbrae.community.declaration`: a community's public record, at `self` in the community account's public repo, naming its `managingApp`. A client that has only the community's DID reads it with `com.atproto.repo.getRecord` to learn where to call `tools.umbrae.community.*`, since the space policy isn't readable before joining. A community without one is unlisted, and invites carry the managing app instead.
- `validate_community_declaration`, `CommunityDeclaration` and `COMMUNITY_DECLARATION`.

## 0.7.1 - 2026-11-26

### Added
- Community membership methods, `tools.umbrae.community.*`: `getCommunity`, `join`, `leave`, `listMembers`, `decide`, `invite` and `remove`.
  - Any managing app serves them, at the `#umbrae_app` endpoint the space policy names, with atproto service auth. Clients call through their PDS with `atproto-proxy`.
  - They're manager-neutral, so a serving app and a PDS that manages its own communities answer the same calls.
- `COMMUNITY_GET`, `COMMUNITY_JOIN`, `COMMUNITY_LEAVE`, `COMMUNITY_LIST_MEMBERS`, `COMMUNITY_DECIDE`, `COMMUNITY_INVITE` and `COMMUNITY_REMOVE`.

## 0.7.0 - 2026-11-26

### Added
- Communities:
  - a `tools.umbrae.space` space with the key `community`, whose authority is the community's own account;
  - its policy is a published `managedspace` (`community_space`, `managed_policy`, accepted by `check_policy`);
  - membership is held by the managing app through `checkAccess`: a serving app, or a PDS that manages its own communities;
  - `SpaceState.members` takes the managing app's answers for managed spaces.
- The "everyone with Umbrae" audience: an account's `everyone` space, also managed (`everyone_space`).
- `tools.umbrae.feed`: an author-driven feed in a community, with up to 5000 authors. `Post.feeds` names up to 3 feeds in the post's own community. `can_view_feed_post` shows a post only while its author is on the feed's current author list.
- `tools.umbrae.listSubscription`, in only-me, naming a list in any Umbrae space. Shown by `can_view_list_subscription`.
- `profile_for_viewer` and `ProfileCopy`: the profile copy a viewer sees is the narrowest audience they're in. `tools.umbrae.profile` gains `updatedAt`.
- `check_labeler_policy` accepts a published managed labeler space.
- `is_managed`, `COMMUNITY_SKEY`, `EVERYONE_SKEY`, `FEED`, `LIST_SUBSCRIPTION`, `MAX_FEED_AUTHORS` and `MAX_FEEDS_PER_POST`.
- Interop coverage of a managed community on the reference PDS, against a stand-in managing app. It checks: member writes tracked, a non-member refused, service auth on every check, removal, and failing closed when the app is down.

### Changed
- **Breaking:** `tools.umbrae.profile` may live at `self` in any audience space: followers, a group or everyone (by the owner), or a community (by the member). It never lives in only-me.
- **Breaking:** lists and list items may live in any audience space, not only in only-me. Exemptions stay in only-me.
- **Breaking:** `Post` is `#[non_exhaustive]` and gains `feeds`. `Record` gains `Feed` and `ListSubscription`.

## 0.6.0 - 2026-11-26

### Added
- `tools.umbrae.profile` matches the public profile:
  - `pronounSets` (up to 10 sets of 1 to 12 forms, as in `app.nearhorizon.actor.pronouns`) and `pronounDisplayMode` (`all` or `firstOnly`), next to the short `pronouns`;
  - `links`: up to 10, each an https `url` with an optional `title` (30 graphemes) and `icon` (png or jpeg, at most 1 MB). Readers hide duplicates and general-purpose shorteners when showing them;
  - `avatarAlt` and `bannerAlt`.
- `PronounSet`, `ProfileLink`, `MAX_PROFILE_LINKS`, `MAX_LINK_TITLE`, `MAX_PRONOUN_SETS` and `MAX_PRONOUN_FORMS`.

### Changed
- **Breaking:** `Profile` gains fields and is `#[non_exhaustive]`, so fields can be added in a patch.

## 0.5.0 - 2026-11-25

### Changed
- **Breaking:** space URIs use the `at:space/` form from the spaces spec (proposal 0016, merged 2026-11-25):
  - a space is `at:space/{spaceDid}/{spaceType}/{skey}`;
  - a record is `at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}`.
  `SpaceRef` and `SpaceRecordUri` format and parse only this form. The legacy `at://{did}/space/...` form fails with `UriError::LegacyForm`.
- **Breaking:** `UriError` gains `LegacyForm` and is `#[non_exhaustive]`.
- `is_space_uri` and `contains_space_uri` also match the new form (any case), and still match the legacy one, so neither form is ever taken for a public URI or let through into public text.
- Commits, MACs, credential subjects and notifications carry the new form, as the reference PDS now does.

### Added
- `SPACE_URI_PREFIX`, `SpaceRef::parse_legacy`, `SpaceRecordUri::parse_legacy`, `is_legacy_space_uri` and `upgrade_legacy`, for reading and rewriting legacy-form URIs.
- `upgrade_space_uris`, which rewrites the legacy-form space URIs stored in a record value, so the author can put the record back. The PDS doesn't rewrite record values itself.

## 0.4.3 - 2026-11-23

### Added
- Labels on hidden reposts: `LabelSubject::HiddenRepost`, accepted by `label_subject` and `validate_labeler_record`. `can_view_repost_label` shows them only to people who may see the repost and the post it reposts; `can_view_label`, which can't see that post, never shows them.
- `hidden_record_of`, which returns the hidden post or repost a label is on.

## 0.4.2 - 2026-11-20

### Added
- Private accounts: a `tools.umbrae.space` space with the key `followers` holds a private account's approved followers. It uses the group policy (`followers_space`, accepted by `check_policy`).
- `tools.umbrae.profile`: the hidden profile, written by the authority at `self` in its followers space. It has display name, bio, pronouns, website, avatar and banner. The avatar and banner are served only through space `getBlob`.
- `tools.umbrae.follow`: a hidden follow, a DID, kept in its owner's only-me space.
- `tools.umbrae.threadgate`: reply rules (mention, following, follower, own list) and up to 300 hidden replies.
- `tools.umbrae.postgate`: detached quotes, and turning quoting off. Both gates are written by the post's author, in the post's space, at the post's key.
- Interop coverage of a followers space, the hidden profile and its blob, and both gates on the reference PDS.
- Public design docs in `docs/design/`.

### Changed
- README brought up to date.

## 0.4.1 - 2026-11-19

### Added
- Hidden lists:
  - `tools.umbrae.list` (purpose `block`, `mute` or `curate`) and `tools.umbrae.listitem`.
  - **Personal lists** live in the owner's only-me space; entries name their list by record key.
  - **Shared lists** are their own space type, `tools.umbrae.listSpace`: the owner writes the list at `self` and its entries, and subscribers are read-only members. The member list is unpublished, so subscribers can't see each other and no app serves the list.
- `tools.umbrae.exemption`, in only-me: don't apply one label value, one labeler's labels, or one list, to one account.
- `validate_list_record`, `list_space`, `list_policy`, `check_list_policy` and `subscriber`.
- `Record::List`, `Record::ListItem` and `Record::Exemption`.
- Interop coverage of a shared list on the reference PDS.

### Changed
- `tools.umbrae.space` now declares the list, listitem and exemption collections. Records in them are validated instead of ignored.

## 0.4.0 - 2026-11-17

### Added
- `tools.umbrae.repost`: a repost of a hidden post, written into that post's own space.
- Quotes:
  - a hidden post may quote a public record, or a hidden post in its own space;
  - `Post.quote` carries the quoted strong ref;
  - the quoted URI is the only place in an embed that may name a hidden record.
- `repost_space`, `quote_space` and `can_view_repost`.

### Changed
- **Breaking:** `Record`, `LabelerRecord`, `LabelSubject`, `Checked`, `RepoChange`, `Update` and `SyncError` are `#[non_exhaustive]`. A `match` on them needs a wildcard arm.
- **Breaking:** `Post` gains a public `quote` field.
- **Breaking:** `tools.umbrae.repost` records validate as `Record::Repost` instead of being ignored.
- Validation now refuses:
  - malformed record embeds;
  - `recordWithMedia` media other than images, video or external;
  - likes and reposts that name a hidden record anywhere but `subject.uri`.

## 0.3.0 - 2026-11-14

### Added
- `tools.umbrae.bookmark`: a bookmark of a hidden post, kept in its owner's only-me space and shown only while the owner may still see the post.
- `can_view_bookmark`.

### Changed
- **Breaking:** `Record` gains `Bookmark`.

## 0.2.0 - 2026-11-14

### Added
- **Private labelers:** the `tools.umbrae.labeler` space type, and the records:
  - `label`;
  - `labelerProfile`, `labelerPolicies`, `labelerReasons`;
  - `labelerAudience`.
- **Labels on:** accounts, public records and hidden posts. A label on a hidden post shows only to people who may see the post.
- **Restricted labels:** a label may name an audience, a permitted list. It then shows only to that list's members, bound to the label's own labeler.
- **Label keys:**
  - signing and verification;
  - the key kept in the labeler's policies;
  - retired keys that still verify older labels.
- `umbrae-sync`: space sync as an admitted app over a caller-supplied transport. It covers credentials, writer listing, full and incremental repo sync bound to the records held, update notifications, and validation by space type.

### Fixed
- A credential's issuer is bound to the space authority.
- Hidden URIs inside public text are caught.
- DRISL decoding caps how much it preallocates.
- Op-log replay is bound to the records held.
- Hosts sending hostile responses are handled.

## 0.1.0 - 2026-11-14

### Added
- Rebuilt on atproto spaces: hidden posts live in space repos on each author's own PDS.
- `umbrae-core`:
  - space URIs;
  - DRISL and DASL CIDs;
  - commits and the LtHash digest;
  - STAR archives;
  - KEM shared secrets;
  - RFC 9421 credential signatures and MACs;
  - credentials, delegation tokens and client attestations;
  - `space:` OAuth scopes;
  - the baseline policies.
- `umbrae-lexicons`: the `tools.umbrae.space` space type, plus `post`, `like` and `group`, with validation.
- `umbrae`:
  - placement of replies and likes;
  - `can_view` rules;
  - group and only-me policies;
  - the public-leak guard.
- The interop harness against the reference spaces PDS.

[Unreleased]: https://github.com/skydeval/umbrae/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/skydeval/umbrae/compare/v0.11.0...v0.12.0
