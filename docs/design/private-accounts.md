# Private accounts

Turning on "private account" makes the whole account permissioned, old posts included. It's a real boundary enforced by spaces, not just "require sign-in".

- **What moves:** posts, reposts and likes, with each post's threadgate and postgate.
- **What stays public:** follows, blocks and lists. Hidden blocks, in the owner's block space, still lock their accounts out.
- **Who sees:** people who pass the owner's rules, checked live like a block, so a rule change applies to every post at once.
- **"Followers" means approved followers:** people request and the owner approves. A plain public follow grants nothing.
- **Reversible:** turning it off moves everything back to public.

There's no Umbrae service. The records live in the owner's PDS, and a serving app (a separate service, or the PDS itself) is the private space's only reader.

## The private space

One per account: `private_space(owner)`, a space of type **`tools.umbrae.private`** at key **`self`**, with the owner as authority.

- **Policy:** `managed_policy(app)`, a published `com.atproto.managedspace.policy` naming the owner's serving app. The app checks it with `check_private_policy(space, app, policy)` before syncing or serving.
- **Collections:** `app.bsky.feed.post`, `app.bsky.feed.repost`, `app.bsky.feed.like`, `app.bsky.feed.threadgate`, `app.bsky.feed.postgate`, `tools.umbrae.private.rules`, `tools.umbrae.private.approval` and `com.atproto.label.record` (in-space labels; see [Labels and takedowns](#labels-and-takedowns)). The posts, reposts, likes and gates are native, so a move is an exact copy and clients reuse their renderers. `PRIVATE_COLLECTIONS` lists the first six; approvals are `PRIVATE_APPROVAL`, apart, since no public alias names one. The declared collections only fill in a bare `space:tools.umbrae.private` scope; Umbrae's scopes name theirs.
- **The type's lexicon** (`type: space`, `key: literal:self`) is published with the others. A PDS resolves it when a client asks for a `space:tools.umbrae.private` scope, and the grant fails if it can't.
- **Readers:** the serving app alone, as in communities. Its `checkAccess` answers:
  - nothing unless the service auth's `iss` is the space authority, `aud` the app and `lxm` `checkAccess`, and the space is a `tools.umbrae.private` at `self` whose owner has registered there;
  - with `repo` absent: `read` for the app's own attested client only;
  - with `repo` set: `read` never, and `write` only while that account passes the owner's rules. The PDS asks only when the account's PDS reports a write into the space, and `write` only adds it to the writer set the app syncs, so it grants nothing else.
- **The owner** reads as authority: its session reads its own repo, and a credential from its own delegation reads the whole space. Nobody else's delegation gets a credential.

### Validation

`validate_private_record(uri, value)` checks what the rules use. The PDS validates the native schemas on ordinary writes.

- **Collections:** one of the six or an approval, with `$type` matching. An in-space label is checked by `validate_space_label`. Anything else (the PDS's policy record) is the caller's.
- **Keys:** TIDs, except the gates, which sit at their post's key, and `rules`, at `self`.
- **The owner's records** may name public records by `at://` (moved replies, likes, reposts and quotes of public posts), and records in this space by either form.
- **Another account's record** counts only if it acts on the owner's thread:
  - a reply whose root is the owner's post and whose parent is in this space;
  - a like, repost or quote of a record in this space;
  - a postgate on its own post here.

  A top-level post, or a threadgate, by anyone else doesn't count.
- **`via`** on a like or repost, as upstream, is a strong ref; a hidden one is a repost in this space.
- **`rules`:** the owner's only.
- **Approvals:** the owner's only, at a TID, with `subject` a DID other than the owner's and a `createdAt` (`PrivateRecord::Approval`). An approval by anyone else doesn't count, even though a writer who passes the rules can put one there and the app's sync will hold it.
- **References:** a record in this space is named by its `at:space` URI, or, for the owner's records, by their public `at://` alias. A space URI of any other space, anywhere in the record, doesn't count.

`umbrae-sync` checks the type with it and returns `Checked::Private`.

## The rules

`tools.umbrae.private.rules` at `self` in the private space, by the owner. Only the owner and the app read it.

```
{ allow: [ #approvedFollowers | #following | #mutuals | #list {list} ], createdAt, updatedAt?, approvalsInSpace? }
```

| Rule | Who passes |
|---|---|
| `#approvedFollowers` | accounts the owner approved: at least one of the owner's approvals names them |
| `#following` | accounts the owner follows publicly |
| `#mutuals` | accounts that follow each other publicly with the owner |
| `#list` | members of one of the owner's own public `app.bsky.graph.list`s; any other list grants nothing |

`can_view_private(viewer, owner, rules, inputs, ctx)` admits the owner, or an account that:
- passes **any** rule;
- has no block with the owner either way: blocks, and list blocks (`app.bsky.graph.listblock`) either one subscribes to. The owner's hidden blocks count too: the app reads the owner's block space on its delegation and folds it into `ViewContext::blocked` (see [Hidden blocks](accounts.md#hidden-blocks)), so `checkAccess` answers no `write` for a hidden-blocked account;
- is active.

It fails closed:
- an empty `allow` means the owner alone;
- an unknown rule type grants nothing;
- with no rules record, `#approvedFollowers` alone applies;
- an input the app can't answer right now (`Tri::Unknown`) grants nothing.

The app answers each input through `PrivateInputs`:

| Input | Source |
|---|---|
| the rules | the private space, which the app syncs with its own attestation and registers notifications for |
| approved followers | the owner's approvals in the private space, from the same sync (`approved_followers`) |
| the owner's follows, lists and blocks | the owner's public repo |
| the viewer's follows, blocks and list blocks | an index the app keeps, or a public AppView |
| active | the viewer's account status |

### Approvals

`tools.umbrae.private.approval` sits in the owner's private space, `{subject: did, createdAt}` at a TID key. The key isn't the DID, since a `did:web` with a port holds `%`, which a record key can't.

- **Approving** a request creates an approval; **removing** a follower deletes their approvals; **refusing** dismisses the request. Several approvals of one account are harmless: it stays approved until the last goes.
- **`approved_followers(space, records)`** gives the set: the subjects of the owner's valid approvals. Others' approvals, invalid ones and records of any other space count for nothing.
- **Written like the rules,** with `validate` unset (or `false`). A PDS that doesn't recognise the lexicon refuses `validate: true`.
- **Live without the owner:** the app syncs the private space with its own attestation and holds a notification registration, renewing both itself. An approval or a removal reaches it at the next notification, whether or not the owner is online. Notifications are best-effort; the app resyncs when it renews, before 10 minutes, so a lost one delays a change by at most that. No followers-space grant or delegation is involved.
- **Private:** only the owner and the app read them, and the read surface never serves them, so approved followers don't see each other.
- A blocked, list-blocked or inactive account sees nothing whatever its approvals say, since blocks are checked first. Clients needn't delete approvals on a block.
- **Moderators** are never approvals.

### Unfollowing

A follower can't delete the owner's approval, so it unfollows at the app: `tools.umbrae.private.unfollow {actor}`, with service auth (`iss` the caller, `aud` the app, `lxm` the method), like `requestFollow`. The app records the unfollow durably, drops any pending request, and answers the caller's new state with `following`. It's accepted from any caller, blocked or not, even with nothing to undo.

- **The unfollow stands until the account asks again.** Until it calls `requestFollow`, none of its approvals count: not the old one, not one in flight across the unfollow, and not one the owner writes unasked. After the request, only approvals the app first saw after it count. Withdrawing a request that's still pending makes the unfollow stand again. So following again is a fresh request, and the owner approves anew.
- **Order, not clocks.** The app compares its own order of events, a counter or a monotonic clock it persists with the unfollows: when it took the request, and when it first saw each approval in a sync. Never `createdAt` or a record key, which the owner's client sets. An approval whose first sighting the app doesn't hold counts as seen before every request, so it fails closed; a record that leaves a sync and comes back is seen afresh.
- **In code:** the app keeps an `Unfollowed` (`Standing`, or `Requested(order)`) per (owner, account), and computes approved followers with `approved_followers_since(space, records, unfollows)`, each record with its first sighting. `approved_followers` is the same with no unfollows.
- **Departures:** `listRequests`, on a call without a cursor, gives `departures`, `[{did, approvals: [rkey]}]`, from `departed_approvals`: the owner's approvals that no longer count. The owner's client deletes exactly those keys, never an account's other approvals, so a newer approval races nothing. A listed key never counts again, so deleting it is always safe. The owner sees no notice beyond its follower list (its approvals minus the departures) getting shorter.
- **`following`** on `getAccess`, `requestFollow` and `unfollow` is true only when the caller is allowed and passes `#approvedFollowers` in the owner's rules. Clients show "Following" and "Unfollow" only then. `requestFollow` takes a request from any caller that isn't following, even one the owner's other rules admit.
- **The other rules are untouched.** An account the owner also admits by `#following`, `#mutuals` or `#list` still sees the posts after unfollowing (`allowed`, `following` false). Otherwise its replies, likes and reposts in the space hide, as on a removal; the client says so first. If the client also wrote a public or hidden follow of the account, "Unfollow" deletes it too.
- **Blocks:** a publicly blocked account may unfollow, though it can't request. A hidden-blocked account's unfollow is recorded like anyone's and answered `blocked`; its departure is listed to the owner. It can't request either (`BlockedByActor`).

### Rules without `approvalsInSpace`

The rules' `approvalsInSpace` says whether `#approvedFollowers` is the approvals only, or may also count the owner's followers space:
- **The serving app reads approvals first.** A client copies and switches to approvals only once its serving app reads them. An app that doesn't read approvals reads the followers space, so a removal made only in approvals would leave the follower admitted there.
- **Without the marker,** the app may also count followers-space members it holds from a sync less than 24 hours old, except an account with an unfollow on record, unless one of its approvals counts. The owner's client runs the copy once at its next start. It re-authorizes first if its grant lacks the approval collection.
- **The copy:** it reads `listRequests` first and skips every account in its requests or departures (a dismissed request stays listed until it's withdrawn or approved). For each other member of the followers space with no approval, create one; then rewrite the rules with `approvalsInSpace: true` in the same `applyWrites` as the last batch (at most 199 approvals beside it). Interrupted, it runs again safely. Finished, it never runs again, so a follower removed later isn't approved again from the followers space, which the copy leaves as it is.
- **With the marker** (`Rules::approvals_in_space`), approved followers are the approvals only. A client making an account private writes it in the first rules record. Absent and `false` read the same; anything else refuses the record, which then shows the account to the owner alone.

The followers space stays for the hidden profile's `#followersAudience` and the followers audience of hidden posts. It's a separate list from the approvals.

## Interactions

- **Placement:** a reply, like, repost or quote of a record in a private space goes into **that** space, in the actor's own repo, whoever the actor is (`reply_space`, `like_space`, `repost_space`, `quote_space`). Anything else a private account writes goes into **its own** private space: its posts, and its interactions on public subjects (`private_actor_space`).
- **A private account acting in another owner's space** is shown under that owner's rules, not its own. Its client says so.
- **A quote that is also a reply** goes where both point. If they point into different private spaces, the client refuses it.
- **Shown** only to viewers who pass the rules, and only while the actor passes too (`interaction_counts`). The PDS keeps listing an actor who lost access as a writer, and the app's credential still reads their repo, so the app filters. The owner may also call `removeWriter`.
- **Replies from outside the boundary:** a public reply naming a private post, in either form, can't be prevented. The app shows it only alongside the post, to allowed viewers; to everyone else its parent is a placeholder.
- **Old public interactions,** made before the move, stay in the actors' public repos. The app resolves them through the alias.
- **Replies to public posts:** the owner's own replies to public posts, new or moved, go into its private space, and are the only Umbrae replies under public posts; in every `tools.umbrae.space` space a reply to a public post is refused. Gates on the private surface stay the client's.
- **Notifications** about in-boundary interactions come from the owner's app (see [Notifications](#notifications)).

## Addresses

A moved record keeps its collection and rkey. `private_uri` maps `at://{did}/{coll}/{rkey}` to `at:space/{did}/tools.umbrae.private/self/{did}/{coll}/{rkey}`, and `public_uri` maps back.

- Any reference to a private owner's record may use either form, in public records and in the space alike. The app maps both to wherever the record lives now.
- Moved records keep their `at://` references; new writes name the record's current location.
- The app matches the owner's records by URI and ignores a CID mismatch, since a move may rewrite a record.
- A lookup by URI answers the same for "doesn't exist" and "not allowed".

## Moving

### Going private

1. **The gate:** add the self-label `!no-unauthenticated` to `app.bsky.actor.profile`, make the profile a stub (without `pinnedPost`), and write `tools.umbrae.private.declaration`.
2. Create the private space with the policy, and write `rules` with `approvalsInSpace: true`.
3. Call `tools.umbrae.private.register` at the serving app.
4. **Move,** in batches of up to 200 records. For each batch:
   - look up each record's space copy: none, **create** it with the same rkey and value; the same CID, no write; a different CID, **update** it;
   - write with `validate: false`, since the PDS already accepted these records;
   - check the space write succeeded, **then** delete the public copies with `com.atproto.repo.applyWrites`.
5. New records go straight to the private space.

Notes on the move:
- **Blobs** need no upload: the account holds them and the space write links them. A blob stays public until the last public record using it moves.
- **Legacy blob refs** (`{cid, mimeType}`) are refused even with validation off. The mover rewrites each to `{$type: blob, ref, mimeType, size}`, with the size from `sync.getBlob`'s `content-length`.
- **A record still refused** is left out and listed to the owner, who may delete it. It's never left public silently.
- **Order:** posts first, newest first, each with its threadgate and postgate in the same batch; then reposts, then likes.
- **Pacing:** a space create costs 3 of the PDS's 5000 points an hour and 35000 a day, so about 1,666 records an hour and 11,666 a day. The mover follows the rate-limit headers, backs off on 429, leaves room for the owner's own writes, and shows the expected time and progress. Until a post moves, the gate hides it only from signed-out viewers.
- **Resumable:** progress is read from both sides, so a stopped move resumes, and running it twice is harmless. A repeated create would fail the whole batch, which is why each copy is looked up first.
- **Deletes during the move** remove both copies.

### Going public

1. Move the owner's records back by the same steps, sides swapped:
   - **what stays** (`stays_private`): the rules and approvals, every record by another account, and any owner's record that names a record that stays, applied until nothing more changes. The client works this out before moving anything, so no public record names, or reveals, a record that stays inside;
   - **everything else** goes public, with the owner's own `at:space` references rewritten to the public form (`going_public_value`).
2. Remove the gate and the declaration, and restore the full public profile if the owner wants it.
3. **Keep the space, the rules and the approvals.** The app goes on serving in-boundary interactions, and the records kept there, to whoever passes the rules. Nobody else's words become public.
4. Deleting the space is a separate, explicit act. The client warns that it drops every in-boundary interaction for good.

### Native move

A PDS may serve `tools.umbrae.private.move {direction: "private"|"public"}` for the authenticated account, doing the move server-side by the same rules and without the rate limits. Clients try it first and fall back to batches on `MethodNotImplemented`.

- **One batch per call:** each call moves up to 200 records, in the order above, and answers `{moved?, done?, refused?}`:
  - `moved`: the records this call moved;
  - `refused`: the records this call refused, left where they were and listed to the owner, who may delete them;
  - `done`: true when nothing is left to move except refused records.
- **Clients call again until `done` is true,** showing progress from `moved` and collecting `refused` across calls. Progress is read from both sides, so a call after an interrupted one picks up where it stopped.

## The serving app

- **`tools.umbrae.private.register`** (the owner): the app records that the account is private here and syncs the private space with its own attestation, registering for notifications. That sync carries the rules and the approvals; the app renews it itself, so it needs nothing more from the owner.
- **`tools.umbrae.private.unregister`** (the owner): the app discards everything it holds for the account and stops answering for its space.
- **With no current private-space state,** `#approvedFollowers` admits nobody.
- **Follow requests:** `requestFollow {actor}` (refused with `NotAllowed` for a public block either way, and with `BlockedByActor` for an account the owner hidden-blocks, storing nothing), `withdrawRequest {actor}`, `unfollow {actor}` (see [Unfollowing](#unfollowing)), `listRequests` (the owner only, with its departures) and `getAccess {actor}`, which returns `owner`, `allowed`, `requested` (only for a real pending request), `blocked` (the owner hidden-blocks the caller, ahead of any request) or `none`, and `following`. A request taken before a hidden block is never listed to the owner. The owner approves with an approval record and refuses by dismissing. The app drops a request once it sees an approval.
- **Unfollows** are the app's own state, kept as durably as requests, with the first sightings they need, in the same store and transaction.
- **The profile:** the private space's app is the owner's serving app, which already reads the profile space. If an owner ever splits the two, the profile-delegation grant applies, and `allowedApps` must list the app.

### Changing serving app

0. Read `listRequests` at the old app and delete every departure, since the unfollows stay behind there. Do the same before an `unregister` the owner means to undo.
1. `updateSpace` the private space to a policy naming the new app. Until step 2, nobody but the owner reads.
2. Register at the new app, and add its client ID to a profile space limited by `allowedApps`. The approvals are already in the space, so the new app reads them with no further grant. The new app retries a `SpaceNotFound` once, briefly, in case the policy write and its sync race.
3. Rewrite the declaration.
4. Call `unregister` at the old app. An old app that has gone away fails closed anyway, since the policy no longer names it.

### Reading

Called at the serving app with `atproto-proxy` and service auth (`iss` the viewer, `lxm` the method). Each applies the rules for the viewer, and shows `tools.umbrae.community.defs#unavailablePost` where a referenced post isn't visible, or `#blockedPost` where only a block hides it.

| Method | Params | Returns |
|---|---|---|
| `tools.umbrae.private.listRecords` | `actor`, `collection`, `limit?` (1 to 100, default 50), `cursor?` | the owner's records in one collection, newest first; `BlockedByActor` or `BlockedActor` for a block either way with the owner |
| `tools.umbrae.private.getRecords` | `uris` (either form, up to 25) | the records, `#blockedPost` where only a block hides one, or `notFound` for each one missing or not allowed |
| `tools.umbrae.private.listInteractions` | `subject`, `collection?`, `limit?` (1 to 100, default 50), `cursor?` | replies, likes, reposts and quotes of one record, in-boundary and public; the block notices for replies and quotes in `blocked` |
| `tools.umbrae.private.getBlob` | `actor`, `cid` | a blob that a record the viewer may see refers to |
| `tools.umbrae.private.getPostThread` | `uri` (either form), `depth?` (0 to 10, default 6), `parentHeight?` (0 to 100, default 80) | `{thread: #threadNode}`: a thread around a post held here |

Records come with references the viewer can't follow removed (`redact_private_value`), as `{uri, cid, author, value}`, for the viewer's own app or client to render:
- an owner's alias (an `at://` URI under the owner's DID in one of the five native collections) of a held record the viewer can't see is removed; one of a visible record, or of nothing held, stays as the stored string;
- a URI naming the owner's rules or an approval, in either form, is always removed;
- other public `at://` references stay;
- an `at:space` reference stays when it names a held record the viewer may see, or the owner's record no longer held (deleted, or moved back out), so an in-boundary reply keeps its `reply` after the owner goes public; otherwise it goes;
- a `reply` stays while every reference in it stays; a record whose required reference goes (a like of a post the viewer can't see) is left out, and is `notFound` in `getRecords`.

`getPostThread` is plain thread assembly. The anchor is a `#threadPost {record, sortAt}`, or `#blockedPost` alone where only a block hides it; anything else, a public record not held here included, is `RecordNotFound`. Parents follow each stored `reply.parent`: a held parent the viewer can't see is a placeholder and the chain continues above it while the app holds the parents; a public parent is a `#publicPost {uri}` that ends the chain, which the client continues with `app.bsky.feed.getPostThread`; a deleted parent is a placeholder, its replies kept and the chain stopping there, as in atproto. Replies go `depth` levels, oldest first, at most 50 a node, with `moreReplies`; in-boundary replies are decided by `private_read`, and public replies naming the node, in either form, are `#publicPost` nodes, holding the owner's own answers to them (`is_reply_to`). The app applies no gates: the client applies the threadgates and postgates it reads with `getRecords`. A later minor release gates the whole private surface at once.

The surface serves the five native collections only. The surface serves the five native collections only. Rules and approvals go to the owner alone, through its own reads, and `getRecords` answers `notFound` for them.

Every method here, and every other `tools.umbrae.private.*` method the app serves, follows [App methods](clients-and-apps.md#app-methods): it may answer `NotAdmitted` to an account the app doesn't serve at all, and a `limit` out of range is `InvalidRequest`.

**Block notices.** The app decides each held record with `private_read(viewer, uri, rules, inputs, ctx)`, with hidden blocks folded into `ctx`:
- **Shown:** the viewer passes the rules, the record counts (`interaction_counts`), and no block or list block runs either way between the viewer and its author.
- **Blocked:** a block either way between the viewer and the record's author, hidden or public, is the only thing hiding it: lifting that one block would show it. `getRecords` answers `tools.umbrae.community.defs#blockedPost`; `listInteractions` lists replies and quotes in `blocked` and leaves likes and reposts out, as Bluesky does.
- **Not found:** anything else, so a notice never confirms a record the viewer couldn't see anyway. A third party never gets a notice for someone else's block.

`listRecords`, whose records are all the owner's, answers a block either way with the owner as `app.bsky.feed.getAuthorFeed` does: `BlockedByActor` or `BlockedActor`.

### Timeline

So a Following feed needn't call `listRecords` once per account, the app serves two more methods, called and authenticated like the read surface:

| Method | Params | Returns |
|---|---|---|
| `tools.umbrae.private.getAdmitting` | `actors` (1 to 100 DIDs) | `{admitting}`: those private here for which `getAccess` would answer `owner` or `allowed`, in the order asked, without duplicates |
| `tools.umbrae.private.getTimeline` | `limit?` (1 to 100, default 50), `cursor?` | `{items: [{record, sortAt}], cursor?}`, newest first; `record` is `getRecords`' `#record` |

**`getAdmitting` reveals less than `getAccess`.** An account that's left out may be public, not served here, outside the rules, `requested` or `blocked`, and nothing tells these apart. An input the app can't answer leaves it out.

**Who feeds a timeline** (`feeds(viewer, owner, rules, inputs, ctx)`):
- the caller's own private account, as on Bluesky's Following feed;
- a private account here that the caller may see now **and follows**, either as an approved follower (`following`, `private_following`) or with a public `app.bsky.graph.follow` from the app's public graph.

Being admitted by `#following`, `#mutuals` or `#list` alone isn't enough. A hidden follow doesn't feed, since the app can't read only-me.

**Items** are the posts (replies included) and reposts written by a feeding account, in any private space the app serves. That includes another owner's space, where its replies and its reposts of that owner's posts live. Each item:
- validates;
- is `Shown` by `private_read` under its own space's rules;
- isn't taken down;
- has an active author.

A repost's subject must also pass:
- **a record in a private space here** (an owner's alias mapped first): held, a post, not taken down, and `Shown` to the caller;
- **a public record:** no block the app knows of between the caller and its author. The client drops a repost whose subject doesn't hydrate;
- **anything else:** left out.

No gate rule is added: the client renders gates from the records, as elsewhere on the read surface.

**Blocks and mutes:**
- The app applies the blocks it knows, as on the read surface.
- The client applies the viewer's mutes, its own hidden blocks and its mod-list subscriptions, which the app can't read.

**Order:** `sortAt` is `sort_at(createdAt, firstSeen)`, the earlier of the two.
- `firstSeen` is the app's wall clock (UTC) at its first sighting of the record, by URI. That's not the unfollow order, which can't be compared with a datetime.
- So a moved or backdated record sits at its `createdAt`, and a future-dated one at its first sighting. A `createdAt` that doesn't parse gives `firstSeen`. A repost sorts by its own `createdAt`.
- `sortAt` is output with `datetime_ms`, to the millisecond. Items are ordered by `(sortAt, uri)`, descending.

**The cursor is only a position,** by the shared rule of [App methods](clients-and-apps.md#app-methods): a full page carries the last returned item's `(sortAt, uri)`; a short page carries a sealed cursor only when the app stopped at its own work bound. Everything is checked again, live, on every page. A malformed cursor is `InvalidRequest`.

**Several apps:** each serves only its own spaces. A client calls each serving app it knows of and merges them with the public timeline by `sortAt`, which for a public item is the earlier of its `createdAt` and `indexedAt`.

Moderators get the ordinary answers here: these aren't moderation paths.

### Notifications

In-boundary activity never reaches a public AppView, so the serving app reports it, mirroring `app.bsky.notification`, through the one notifications surface every app serves, `tools.umbrae.notification.*` (`listNotifications`, `getUnreadCount`, `updateSeen`; see [Clients and apps](clients-and-apps.md#notifications)). Its private items follow the rules below. `tools.umbrae.private.listNotifications`, `getUnreadCount` and `updateSeen` were removed in 0.11.0.

`#notification` is `{uri?, cid?, author?: {did}, reason, reasonSubject?, record?, community?, isRead, indexedAt}`. `uri`, `cid` and `record` are present only for the record-based reasons; `record` has the references the recipient can't follow removed, as on the read surface.

**Who gets each reason** (`notify_targets(uri, value)`). Notifications come only from posts, likes and reposts held in a private space this app serves:

| Record | Recipient | Reason | `reasonSubject` |
|---|---|---|---|
| like, repost | the subject's author | `like`, `repost` | the subject |
| post with `reply` | the parent's author, and the root's if someone else | `reply` | the parent, or the root |
| post quoting an `app.bsky.feed.post` | its author | `quote` | the quoted post |
| post with mention facets | each valid mentioned DID (`mentions`) | `mention` | none |
| a pending request | the owner | `follow-request` | none; `author` is the requester |
| a request approved | the follower | `follow-approved` | none; `author` is the owner |

- **One per record and recipient:** `reply` over `quote` over `mention`. Nobody is notified of its own record.
- **`reasonSubject`** gives where the subject lives now (`current_subject`). An owner's alias held in the space gives its `at:space` form. An owner's `at:space` record the app no longer holds (moved back out on going public, or deleted) gives its public form. `uri` is the record's `at:space` URI.
- **Follow rows:** the app keeps one row per (owner, account) for each follow reason, at its UTC wall clock:
  - when it took the request;
  - when it dropped the request because an approval counted.

  A new request or approval replaces the row. An approval nobody asked for (unasked, or the copy from the followers space) gives no `follow-approved`.

**The live check,** on every page and every count, under the rules of the record's own space:
- **record-based** (`notification_shown`):
  - `private_read` shows the record to the recipient. That means the recipient passes the owner's rules, the record counts, and no block runs either way with the author;
  - the author is active;
  - the record isn't taken down;
  - a subject held here is `Shown` to the recipient;
  - another account's `at:space` subject that the app doesn't hold gives nothing.
- **`follow-request`** (`follow_request_shown`): the request is pending, the requester is active, and no block, list block or hidden block runs either way.
- **`follow-approved`** (`follow_approved_shown`): the follower is `following` now, and the owner is active.

So **a mention notifies only accounts the space's owner admits**, and nothing reaches an account outside the rules. An account that loses access loses every notification from that space, read or not. One admitted later sees older records that now pass, as `getRecords` would show them. A notification is never a block notice: a block shows only as absence.

**Read and `seenAt`:**
- The app keeps one `seenAt` per caller. `updateSeen` refuses a value that isn't a datetime. It never moves the stored value back or past the app's clock (`advance_seen`).
- **Read or not is the app's own clock** (`is_read`). A notification is unread when no `seenAt` is stored, or when the app first saw it after `seenAt` and its `createdAt` is less than an hour (`NOTIFY_READ_GRACE_MS`) before `seenAt`. A follow reason is unread when its time is after `seenAt`. So a record that syncs late stays unread, and a moved history comes in read.
- A notification can be unread while its `indexedAt` is before `seenAt`, so clients use `isRead`.
- `getUnreadCount` counts what `listNotifications` would give that is unread, stopping at 1000 and at the app's own work bound (`count_unread`); `lowerBound` says when the count may be higher.

**Order:** `indexedAt` is `sort_at(createdAt, firstSeen)` for a record, as the timeline's `sortAt`, and the row's time for a follow reason. Items are ordered by `(indexedAt, key)`, descending, where the key is the record URI, or the follow reason with the author. The cursor follows the shared paging rule. `reasons` filters, and an unknown reason matches nothing.

**Clients:**
- **Which apps to poll:**
  - its own serving app, for as long as it keeps a private space, going public included (read from the space's policy);
  - the apps of private accounts it requested, follows, or wrote into. It keeps the app of each space it wrote into, since a declaration goes when its owner goes public;
  - the apps in the declarations of accounts that follow it publicly.
- **Merging:** it merges these with `app.bsky.notification.listNotifications` by `indexedAt`, sums the counts, and dedups by `(uri or author, reason)` while an owner changes app.
- **`updateSeen`:** it sends the same `seenAt` to each app. It does so first at an app that returns no `seenAt`, or everything there shows unread.
- **Its own filters:** it applies the viewer's mutes, its own hidden blocks the app doesn't hold, and its mod-list subscriptions. An app that holds the caller's mute subscriptions may apply them as well, in `listNotifications` and `getUnreadCount` alike. Otherwise `getUnreadCount` still counts muted items, so a client wanting an exact badge counts from the list.
- **Gates:** they're the client's, as on the rest of the read surface. A reply or quote the gates refuse still notifies.

**New posts:** private spaces give no new-post notifications. The account's choice (`tools.umbrae.notificationPrefs`, see [New-post notifications](hidden-posts.md#new-post-notifications)) covers groups, followers spaces and communities, not private spaces.

## Public face

- **Declaration:** `tools.umbrae.private.declaration` at `self` in the owner's public repo, `{servingApp, createdAt}`. Others' clients learn the account is private and where to call the methods above.
- **Public profile:** a stub the owner chooses (a display name and avatar, or nothing), plus `!no-unauthenticated`.
- **The full profile** is the one hidden profile, with the audience `#privateAudience`: whoever passes the rules. Only the private space's serving app serves it (`AudienceSource::private_viewer`, false by default).
- **What the public sees:** the stub, the declaration, the public follows, blocks and lists, and no posts.

## Moderation

The serving app's moderators may see private accounts through its moderation paths. They don't count as passing the rules: they get no `checkAccess` write, and never show as followers, in `getAccess` or in requests.

### Labels and takedowns

The private space isn't a `tools.umbrae.space`, so the rules for spaces in general apply (see [Takedowns](overview.md#takedowns)):
- **The owner's `!takedown`** on a record here, an interactor's reply for instance, hides it where the serving app's spaces configuration honors it for `tools.umbrae.private`, which it does by default (`apply_takedowns`).
- **In-space labels** count only from accounts the app lists in `SpaceState.label_writers`, the writer set minus the owner, and only where the reader trusts them as labelers. Interactors are in the writer set too, so trust is what decides. Labels on the native collections are ordinary in-space labels; `neg: true` and a subject outside the space never apply.
- **After a `removeWriter`,** the app keeps a label writer's last-synced labels, as in communities, and `RecordsTakendown` is handled as for any space ([Clients and apps](clients-and-apps.md#keeping-a-copy-honest)).

## Known limits

- Copies public services already hold aren't recalled: AppView caches, image and video CDNs, firehose consumers and archives.
- Until a post moves, signed-in viewers elsewhere can still see it.
- After going public, in-boundary interactions still show only under the rules, so the public thread is thinner than the owner's view of it.
- A follower removed from an account whose rules lack `approvalsInSpace` may keep access for up to 24 hours, while the app counts its held copy of the followers space.
- A client that doesn't recognise `approvalsInSpace` may drop it when it rewrites the rules.
- Unfollows live at the serving app. If it goes away before the owner's client deletes the departures, a stale approval left behind counts again at the next app. The client deletes departures whenever it reads requests, so the window is short.
- A public account's repost or reply inside a private space reaches no timeline, since only private accounts here feed. Neither do an account's interactions kept in other spaces once it goes public.
- If the serving app loses its first sightings, a future-dated record moves down to its new sighting.
- **Notifications:**
  - A public reply to an owner's moved post notifies nobody.
  - A reply or quote the gates refuse still notifies.
  - A record the app first sees more than an hour after its `createdAt`, and after `seenAt`, arrives read.
  - Editing a record keeps its first sighting.
  - An app the client doesn't poll is missed. Admission by `#list`, or an approval nobody asked for, can't be discovered.
  - Bluesky's `like-via-repost` and `repost-via-repost` aren't mirrored.
  - A private `reply` notifies the author of the root the record claims.
- Another account's reply naming the owner's alias of a public post that isn't in the space is served to admitted viewers.
- No app enforces a gate on any private method, `getPostThread` included: the client does. A later minor release gates the whole private surface at once.

## Scopes

| Use | Scope |
|---|---|
| the owner's private space | `space:tools.umbrae.private?collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.threadgate&collection=app.bsky.feed.postgate&collection=tools.umbrae.private.rules&collection=tools.umbrae.private.approval&manage=create&manage=update&manage=delete` |
| acting in others' private spaces | `space:tools.umbrae.private?authority=*&collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.feed.like&collection=app.bsky.feed.postgate` |

The space type's lexicon, with the approval collection, is published before any client asks for the owner's scope. The serving app needs no followers-space grant for private accounts.
