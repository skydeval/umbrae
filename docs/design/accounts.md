# Followers, profiles, follows and gates

## Approved followers

A private account's **approved followers** are a `tools.umbrae.space` space with the key **`followers`**. It works exactly like a group:
- the group policy (`followers_space`, `check_policy`);
- followers are members with `read` and `write`;
- the member list is published, so approved followers see each other;
- every post, reply, like, repost and quote rule applies unchanged.

Follow requests are the app's business and never public. Approving a request is `putMembers`, and removing a follower is `removeMembers`.

A **private account** moves its posts, reposts and likes into a private space that only its serving app reads, and shows them to whoever passes its rules. Approved followers are one rule. See [Private accounts](private-accounts.md).

## Hidden profile

`tools.umbrae.profile` is one record at `self` in the owner's profile space, listing the audiences that see it (see [One profile, many audiences](communities.md#one-profile-many-audiences)). Approved followers see it when `followers` is listed. Fields: `{displayName?, description?, pronouns?, pronounSets?, pronounDisplayMode?, website?, links?, avatar?, avatarAlt?, banner?, bannerAlt?, pinnedPost?, labels?, audiences, createdAt, updatedAt?}`, with `app.bsky.actor.profile`'s limits. `website` and every link `url` are https URLs. There are at most 10 links, each with an optional 30-grapheme `title` and an `icon` image. The pronoun sets follow `app.nearhorizon.actor.pronouns`.

- **Links stay inline.** Upstream links are strongRefs to `app.bsky.actor.link` records, with a 40-grapheme title and a 100 KB icon. One record keeps the audiences atomic for the single profile, so Umbrae keeps them inline with the limits above. Loosening the title would make older readers drop the whole profile.
- **`labels`:** self-labels, as on the public profile.
- **`pinnedPost`:** a strong ref to one of:
  - a public `app.bsky.feed.post`;
  - a `tools.umbrae.post` by the owner in one of its own `tools.umbrae.space` spaces;
  - the owner's `app.bsky.feed.post` in its private space, by its `at:space` URI or its public alias.

  Anything else refuses the profile. A reader shows the pin only to a viewer who may see that post (`can_view_pinned_post`, with the post's space state, or whether the viewer passes the owner's private rules), and nothing in its place otherwise. A pin naming a group post shows that group's key to every app that reads the profile, as the audience list does; the owner's client says so before pinning one.
- **`joinedViaStarterPack`** isn't carried: it's a public growth attribution with no reader inside an audience.

The avatar, banner and link icons are blobs referenced only from the profile space:
- the owner fetches them with space `getBlob` and its own session; the serving app, with its credential for the profile space. Both check the CID;
- everyone else gets them through `tools.umbrae.actor.getProfileBlob` from their serving app, which serves a blob only to someone who may see the profile and only if the profile refers to it;
- the public `sync.getBlob` doesn't serve them.

### Hidden status

A native `app.bsky.actor.status` at `self` in the owner's profile space, beside the profile. The PDS refuses any other key.
- **Validation:** the owner's own; `status` and `createdAt` required; `durationMinutes`, when present, a positive integer. The `embed`, when present, is `app.bsky.embed.external` only, with an `https` link. The PDS takes any embed there, since the union is open, so that rule is Umbrae's. Its `thumb` is an image (png, jpeg or webp, at most 1 MB). Nothing in it names a hidden record.
- **Who sees it:** exactly who sees the profile (`can_view_status`), so blocks, hidden blocks included, cut it either way. With no profile it shows to nobody. After `createdAt + durationMinutes` it isn't shown; without `durationMinutes` the reader applies its own limit. A status value the reader doesn't recognise shows nothing.
- **Reading:** `tools.umbrae.actor.getProfile` returns it in `status`. `getProfileBlob` serves its thumb only while it shows to that viewer (`can_view_status_blob`).
- **Writes** follow the profile's "after every write" steps: a fresh delegation to each serving app and each community app, with `tools.umbrae.space.putDelegations`.

## Hidden blocks

A hidden block locks the blocked account out of the owner's hidden content: its hidden posts and groups, its private account, and its profile and status. It's never broadcast.

### The block space

`tools.umbrae.space` at key **`blocks`** (`blocks_space(owner)`), with the personalspace policy (`only_me_policy()`). The owner's client creates it before its first block. `check_policy` accepts `blocks` with that policy only. It holds native `app.bsky.graph.block` records and nothing else of Umbrae's:
- **The record:** at a TID, by the owner, `{subject, createdAt}`, with `subject` a DID other than the owner's. The PDS validates the native schema on write.
- **Why its own space:** every app that serves the owner's hidden content must read the list, and a credential reads a whole space. Only-me would hand those apps every bookmark, hidden follow, list, exemption and notification choice; the profile space reaches only the apps of its audiences. The block space holds the list and nothing else.

### Who gets it

The list goes to every app that gates access to the owner's hidden content, often one app:
- **each serving app** the owner hands its profile space to;
- **the private space's app;**
- **the managing app of the owner's everyone space.**

After every write to the block space (create, block or unblock), the owner's client hands each of them a fresh delegation for it with the delegation handoff, `tools.umbrae.space.putDelegations` ([The delegation handoff](clients-and-apps.md#the-delegation-handoff)). **Community apps** where the owner is a member get it the same way (see [Communities](communities.md#hidden-blocks-at-a-community-app)). A serving app holding the owner's OAuth session may fetch delegations itself instead.

An app keeps the list it holds when a handoff fails: a spent token, a slow host or a refusal never unblocks. It drops the list only when the host answers `SpaceDeleted`, or when the owner withdraws it. So **deleting the block space** is: delete it, then send `{space, withdraw: true}` to every app the client handed it to. After the owner's host changes, a block space answering `SpaceNotFound` keeps applying until it's dropped 72 hours later, so a migration never unblocks.

### What enforcement does

An app holding the list reads it with `hidden_blocks(space, records)` and folds it into `ViewContext::blocked`: the owner and each subject are blocked either way. Every rule that already denies on a block then denies: records, spaces, reposts, feeds, bookmarks and list subscriptions; `can_view_profile`, and with it the status and the pin; and `can_view_private`. An everyone space's managing app answers `checkAccess` with nothing for the blocked account in the owner's everyone space.

### Without broadcasting

A hidden-blocked account is told it's blocked, exactly as with a public block. Only it learns so: the block stays out of the public repo, and third parties see nothing new.
- **Block notices:** where a block either way between a viewer and a post's author or authority, hidden or public, is the only thing hiding it, the app shows `tools.umbrae.community.defs#blockedPost`, to the blocked account and to the owner alike (see [Block notices](hidden-posts.md#block-notices)). Where anything else hides it too, the unavailable placeholder or `notFound`, so a block never reveals that a removed author is behind it.
- **Relationships:** `tools.umbrae.actor.getRelationships {actors}` (`ACTOR_GET_RELATIONSHIPS`, 1 to 25 DIDs), at a serving app with service auth (`iss` the viewer), answers `{did, blockedBy, blocking}` for each from the block spaces the app holds (`hidden_relationship`): `blockedBy` when that account hidden-blocks the viewer, `blocking` when the viewer hidden-blocks it, false where the app doesn't hold the list. It covers hidden blocks only and answers only the viewer's own; public blocks are in the public graph. Clients show the block as they show a public one.
- **The profile:** `getProfile` still answers `ProfileNotFound` to a hidden-blocked viewer; its client tells the block from `getRelationships`.
- **Private accounts:** `getAccess` and `unfollow` answer `blocked` to a hidden-blocked caller, and `requestFollow` refuses it with `BlockedByActor`, storing nothing (see [Private accounts](private-accounts.md#unfollowing)).
- **Nothing public** is written to the owner's repo.

### Spaces whose members read directly

Group and followers members, and list-space subscribers, read with their own credentials. Members may also read a group or followers space through an app serving it (`tools.umbrae.space.*`), which serves only the current members of its fresh copy. Either way, the owner's client also removes the blocked account from every group it's authority of, the followers space and every list space it owns.
- The other members see a removal, as for any. The blocked account sees that it lost access. Nobody is told why.
- The blocked account's records in those spaces drop out of every view, as it's no longer a writer. A credential it already holds lasts until it expires, at most an hour.
- Unblocking restores no membership: the client offers to re-add the account, and warns before adding a blocked account to a group, followers space or list space.

### Limits of a hidden block

- **Spaces the owner doesn't control:** the owner's records in a space someone else controls, a reply in another's group or an interaction in another's private space, stay readable by whoever that space admits. Apps holding the list hide them, but direct reads go around the apps. The client offers to delete them, or to leave.
- **Only hidden content:** the owner's public posts and public profile stay as public to the blocked account as to anyone.
- **Labeler spaces are unchanged.** If the owner runs a private labeler, its readers are members who read directly; the owner removes one by hand if it wants to.
- **Moderation is untouched:** moderators keep their paths, and a labeler acting as a label writer keeps its write access.
- **Third parties:** an app may also hide the blocked account's replies, likes, reposts and quotes of the owner's records from other viewers. It's optional, and the community reading methods don't take it: hiding a reply from a third party under the owner's post, while it shows elsewhere, would reveal the hidden block ([Reading methods](communities.md#reading-methods)).
- **In the owner's own views,** its client applies the list everywhere, public and hidden.
- **What it reveals:** the whole list to each app it's handed to, community apps included (the client says so the first time it hands it to one); the block space to the owner's PDS; a removal to group, followers and list-space members; and the block itself to the blocked account, as a public block would.
- **Timing:** an app applies a block from its next sync of the block space, at once after the client's handoff, which syncs a block space before answering `ok`.

A mod-list subscription with `action: block` is a different thing: it lives in only-me and applies only in the subscriber's client (see [Applying them](lists.md#applying-them)).

## Moving to another PDS

Space URIs name DIDs, never hosts, so no record is rewritten when an account moves. What's lost is host-side state: notification registrations, credential revocations and deleted-space tombstones.

- **Before migrating:** the owner's client finishes the move from copies (step 5 of [Moving from copies](communities.md#moving-from-copies), deleting every copy).
- **After migrating:** the client runs the "after every write" steps once: a fresh delegation to each serving app, and to each community app its audiences name, with `tools.umbrae.space.putDelegations`.
- **A lost tombstone:** a profile space deleted before the move answers `SpaceNotFound` at the new host, not `SpaceDeleted`, so a reader could fall back to legacy copies. The copy fallback is **sticky per DID** at the serving app: once it has seen an owner's profile space or its tombstone, it never falls back to copies for that DID, on any host. The serving app keeps that in its own table.
- `allowedApps` moves with the policy, and the member list stays empty.
- **Policy and member records** come from the space's configuration, not from the archive, on the reference PDS: `importRepo` drops them, and the new host publishes them again in the owner's repo, as the policy says (see [Moving to another PDS](clients-and-apps.md#moving-to-another-pds)).
- **Blobs:** they're copied after the repos are imported, so the imported records already reference them.
- **Known limit, members left on the old host:** while the moved account still exists, deactivated, on its old host, that host routes its own users' writes in the account's spaces to the deactivated copy, and never tells the new host. Seen on the reference PDS and atproto-pds; Aurora-Locus delivers to the new host. Their posts reach apps only at the next full fetch. A serving app runs one daily, but atproto-pds also refuses that fetch at the old host. Deleting the old account ends it: from then on the old host notifies the new one. So the moving client deletes the old account once the move is checked, and apps keep the daily full fetch.

### The block space after a move

The block space moves like any personalspace. After migrating, the client hands each app a fresh delegation for it, community apps included, with `tools.umbrae.space.putDelegations`.

## Hidden follows

`tools.umbrae.follow {subject: did, via?, createdAt}` lives in the follower's own only-me space, with a TID key. `via`, as upstream, names the starter pack the follow came from: a `tools.umbrae.starterpack` the follower may see, by its `at:space` URI, or a public `app.bsky.graph.starterpack`. It's checked, not returned. It feeds a hidden Following timeline. It's separate from approval into a private account: membership is the access, and the follow is the follower's own list.

## Gates

Both gates are written by a post's author, in the post's space, at the post's own record key. That's the same placement Bluesky uses.

- **`tools.umbrae.threadgate`:**
  - `allow` rules: `#mentionRule`, `#followingRule` (the author's public or hidden follows), `#followerRule` (approved followers) and `#listRule` (one of the author's own personal lists).
  - An absent `allow` means everyone who can see the post may reply; an empty one means nobody but the post's author, who is always admitted by its own gate. A rule type a reader doesn't know admits nobody; the gate's other rules still apply.
  - `hiddenReplies` holds up to 300 replies, hidden for everyone but their authors.
- **`tools.umbrae.postgate`:** `detachedEmbeddingUris` lists quotes shown without the post, and `#disableRule` turns quoting off.
- **Hidden URIs:** a gate names hidden records only as posts in its own space, or in a community, in any member's space for it.

Gates are enforced where posts are shown. Every member writes into their own repo, so nothing can stop a reply from being written.

**Through an app** (`tools.umbrae.space.*` and the community methods), a post view carries `replyGate`, the root's rule kinds (`mention`, `following`, `follower`, `list`, never a list or who passes), and `viewer.replyDisabled`, computed from exactly the inputs the app enforces with. In groups, followers and everyone spaces, hidden follows and personal lists count only at an app holding a fresh copy of the author's only-me; elsewhere those rules admit nobody, so two apps may show a reply differently.

**In a community** the community's app enforces gates, and it holds only community spaces and public data (see [Gates and reply rules](communities.md#gates-and-reply-rules)):
- a threadgate governs replies in every member's space, and `hiddenReplies` may name them;
- `#mentionRule` works, and `#followingRule` counts only the author's public follows;
- `#followerRule`, `#listRule` and hidden follows need spaces the app doesn't read, so they admit nobody there, and clients don't offer them for community posts;
- a gate keeps applying after its post stops showing, until the app syncs its deletion.

Enforcing in views has a side effect: the replies that do show reveal who a rule allows. A `#followingRule` hints at the author's hidden follows. A `#followerRule` shows group members who are approved followers. A `#listRule` shows who's on the list. A viewer's own `replyDisabled` tells it the same about itself without replying: a viewer admitted only by a hidden follow or a personal list learns so.
