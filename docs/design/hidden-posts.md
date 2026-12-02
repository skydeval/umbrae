# Hidden posts

## Spaces

Space type `tools.umbrae.space`. The author's DID is the authority.

| Audience | skey | Policy |
|---|---|---|
| a group | a TID | memberspace: not public, policy published, member list published |
| only me | `self` | personalspace: only the authority |

Other audiences have their own keys: a private account's `followers`, the `everyone` space, the `profile` space, and each writer's own space for a community, keyed `c-` plus 32 base32 characters (see [Communities](communities.md)).

- **Groups:**
  - The group's name is a `tools.umbrae.group` record at rkey `self`, written by the authority.
  - Members are added with `putMembers` and get `read` and `write`.
  - The member list is published to members only, so a serving app can learn who may see the posts. Members see who else is in their own groups, never the members of groups they aren't in.
- **Policy checks:** `check_policy` refuses any group that is publicly readable or writable, or that doesn't publish its policy and members. Clients check before writing, and readers check before showing.

## Records

| NSID | Key | What | Where |
|---|---|---|---|
| `tools.umbrae.post` | TID | a post: the fields of `app.bsky.feed.post` | the chosen space |
| `tools.umbrae.like` | TID | `{subject: strongRef, createdAt}` | the liked post's space |
| `tools.umbrae.repost` | TID | `{subject: strongRef, createdAt}` | the reposted post's space |
| `tools.umbrae.group` | `self` | `{name, description?, createdAt}` | a group, by its authority |
| `tools.umbrae.bookmark` | TID | `{subject: strongRef, createdAt}` | the owner's only-me space |
| `tools.umbrae.notificationPrefs` | `self` | `{newPosts?, createdAt, updatedAt?}` | the owner's only-me space (see [New-post notifications](#new-post-notifications)) |

Each person writes into **their own repo** in the space. A member's reply, like or repost lives in their repo inside the author's space.

## Placement

| Record | Goes into |
|---|---|
| a reply to a hidden post | the parent's space (`reply_space`) |
| a reply to a public post | not in an Umbrae space: quote it into the space instead (a private account's own replies go into its private space) |
| a like | the liked post's space (`like_space`) |
| a repost | the reposted post's space (`repost_space`) |
| a quote of a hidden post | the quoted post's space (`quote_space`) |
| a quote of a public record | whichever space the author picks |
| a bookmark | the owner's only-me space |
| notification choices | `self` in the owner's only-me space |

So a reply, like, repost or quote of a hidden post never reaches anyone outside that post's audience.

The placement helpers take the actor. **In a community**, everyone writes only into their own space: a reply, like, repost or quote of a post in a community space goes into the actor's own space for the same community (same type and key), whose audience is the same community. A reply that also quotes goes there too.

**In an everyone space**, interactions follow the post as in a group. Its managing app answers `checkAccess` with `read` and `write` for each account it admits, so their replies, likes and reposts there enter the writer set, and with `write` alone for the labelers it applies.

## Validation

`validate_record(uri, value)` applies the lexicon's constraints plus these rules. A record that fails is dropped. In a community space, "its own space" below means any space of the same type and key, so a record may name posts in other members' spaces for the same community, never another community's.

- **Replies:**
  - a reply's parent and root are hidden posts in its own space;
  - a reply naming a public parent or root is refused, and isn't served. A record of that shape written before 0.11.0 stops being served too; a client may offer to rewrite it as a quote. An app may grandfather the ones it already held when it upgraded: it records their exact `(uri, cid)` at the upgrade and keeps serving those as before. The list only shrinks: an edit (a new `cid`) or a delete removes an entry, and nothing is added after the upgrade. Every other record of that shape is refused.
- **Gates:** a `tools.umbrae.threadgate` or `tools.umbrae.postgate` with a rule type the reader doesn't know stays valid. The unknown rule admits nobody (in a postgate, disables nothing), so the gate fails closed.
- **Likes and reposts:**
  - the subject is a `tools.umbrae.post` in the record's own space;
  - `via` (the repost the like or repost came through, as upstream) is a strong ref to a public record or to a `tools.umbrae.repost` in the record's own space;
  - nothing else in the record may name a hidden record.
- **Embeds:**
  - **Allowed types:** images, video, gallery, external, record and recordWithMedia.
  - **Record embeds (quotes):** a record embed names either a public record or a `tools.umbrae.post` in the quoting post's own space. The quoted URI is the only field in an embed that may name a hidden record.
  - **recordWithMedia:** its media must be images, video, gallery or external.
  - **Galleries** (`app.bsky.embed.gallery`), as upstream: at most 20 items. Each `#image` item has an `image/*` blob of at most 2 MB, alt text and an aspect ratio. Item types newer than `#image` pass, since the union is open.
- **Self-labels and tags**, as upstream: `labels` is `com.atproto.label.defs#selfLabels` with at most 10 values of at most 128 bytes, and `tags` at most 8 strings of at most 64 graphemes (`Post::labels`, `Post::tags`). Self-labels apply to a hidden post as they do to a public one. Neither may name a hidden record.
- **Groups:** a group record is the authority's own, at `self`.
- **Bookmarks:**
  - the authority's own, in only-me;
  - its subject is a hidden post.
- **Notification choices:**
  - the authority's own, at `self`, in only-me;
  - `createdAt` a datetime; `updatedAt`, when present, a datetime; `newPosts`, when present, a string of at most 64 bytes, kept as written;
  - no hidden-URI rule, and unknown fields are ignored, so a field a reader doesn't recognise never makes it drop the record.
- **Everything else:** unknown fields are allowed, as Lexicon evolution allows. Collections that aren't Umbrae's are left to the caller.

## Who sees what

`can_view_record(viewer, uri, space state, context)`:

- **Allowed:** the space's authority always sees it. Otherwise the viewer must be a member with `read`.
- **Denied:**
  - a block between the viewer and the author or authority;
  - an inactive author or authority;
  - anything unknown.
- **Records drop out:** records from repos that aren't current writers are hidden, so a removed member's replies and likes disappear with them.
- **Taken down:** a record in `SpaceState.taken_down` shows to nobody, its author included (below).
- **The rest:**
  - `can_view_repost`: the viewer may see both the repost and its subject, given both spaces' states: the same space, or in a community, two spaces of it.
  - `can_view_bookmark`: only its owner, and only while they may still see the bookmarked post.
  - A quoted hidden post is looked up in its own space's state. If the viewer can't see it, it shows as unavailable, while the quoting post still shows.

### Block notices

Where a block between the viewer and a hidden post's author or authority, in either direction, is the only thing hiding it, the serving app shows the block notice, `tools.umbrae.community.defs#blockedPost` (`BLOCKED_POST`), as `app.bsky.feed.defs#blockedPost` is for a public post (`referenced_post` answers `Blocked`):
- **Which blocks:** public blocks and list blocks, hidden blocks ([Hidden blocks](accounts.md#hidden-blocks)) and block-action subscriptions to hidden or public mod lists, wherever the app knows of them. A client applying its viewer's own subscriptions shows the same notice.
- **The shape:** `{uri, blocked: true, author: {did, viewer: {blockedBy?, blocking?}}}`. `uri` is the post's `at:space` URI, a plain string; `viewer` says which way the block runs, where the app knows.
- **Only the reason:** where anything else hides the post too (deleted, its author no longer a writer, a policy failing, not held), the app shows the unavailable placeholder, so a block never reveals that a removed author is behind it.
- **Only the two parties:** a third party gets the post, the placeholder or not found, as without the block. A hidden block gives it nothing new.

## New-post notifications

An account chooses whether to hear about new posts in its audiences with `tools.umbrae.notificationPrefs` at `self` in its only-me space, `{newPosts?, createdAt, updatedAt?}` (`Record::NotificationPrefs`). Only the owner and the owner's serving app read it: the app reads it on the owner's delegation, with the bookmarks and hidden follows. It names nobody, and authors never learn who turned notifications on.

| `newPosts` | New top-level posts by others in |
|---|---|
| `groups` | the groups and followers spaces the account can read |
| `all` | those, plus the account's communities |
| `off`, missing, or any other value | nothing |

A missing record means `off` too (`NewPosts::from_prefs`). `NewPosts::covers` says which spaces a level reaches: a group (a TID key) or `followers` for `groups`, and community spaces (`c-` keys) as well for `all`. Never only-me, the profile, the block space, `everyone`, a list space or a private space.

**The serving app's rules** (`new_post_shown`), checked at read time on every page and count:
- a `tools.umbrae.post` with no `reply`, not the account's own;
- in a space the level covers;
- `can_view_record` shows it to the account now: it may read the space, the author is a current writer and active, the post isn't taken down, and no block runs either way. The app folds in every block it holds: public blocks and list blocks, the account's hidden blocks, and block-action subscriptions in only-me;
- the author isn't muted by a mute the app holds (the account's mute-action list subscriptions in only-me, after exemptions). The client applies the mutes the app can't read, as Bluesky's, and its own hidden blocks the app doesn't hold;
- one notification per post and account: where the post already notifies the account for another reason, such as a mention or a quote, that reason alone shows.

**No backfill.** The app keeps the versions of the record it has seen (`PrefsHistory`), and a post notifies under the level in effect at the post's time, `sort_at(createdAt, firstSeen)`. So a moved or backdated post written before the choice stays out, and a post written just after it but synced late still counts.
- **When a version takes effect:** at its boundary, `updatedAt`, else `createdAt`, when that lies between the app's sighting of the version before it (or, for the first, when the app began reading only-me) and its own sighting. Otherwise at the app's sighting of it. A stale boundary never reaches back over an earlier version, and a clock running ahead never delays one.
- **Changes keep history:** widening adds the new spaces from then on; narrowing or `off` stops new notifications and leaves the earlier ones; a rewrite at the same level changes nothing. A deleted record is `off` from the app's sighting of the deletion.
- **Clients** set `createdAt` to now on the first write, and `updatedAt` to now on every later one.

**Who learns the level:** the record is read by the owner and its serving app. Any other app learns it only when the owner's client sends it with `tools.umbrae.notification.putPreferences {newPosts}`: at its serving apps, the community apps it polls, and any app that serves it a group or followers space. The client reads the record fresh before every send. The app keeps each level from its receipt until it expires (`callAgainBy`, never less than 7 days ahead); a level not sent again reads as `off`, with no backfill. Where the app holds the owner's only-me, the record governs; when it drops that copy, the levels sent take over (`PrefsHistory::set_source`, `Receipts`).

**Delivery** is `tools.umbrae.notification.*` at each app, with the reason `subscribed-post`.

**Known limits:**
- **Communities:** only a community's app reads its spaces, and only-me goes only to the account's serving app. So `all` reaches the communities the serving app itself manages, and those whose apps the client sends the level to with `putPreferences`; a community app the client doesn't send it to never learns the choice.
- **Groups the app can't read,** such as one whose `allowedApps` leaves it out, give nothing.
- **A deletion** carries no time, so posts between it and the app's next sync still notify under the old level.
- **A lost history** starts again from the record as it stands, from when the app lost it.

## Verifications and feed generators

Both are written by the authority of an audience space, for its audience: a group, followers, the writer's own community space, or everyone. Never only-me, the profile space, the block space or a list space. Both sit at TIDs, and neither names a hidden record.

### Hidden verification

The native `app.bsky.graph.verification` `{subject, handle, displayName, createdAt}`, as upstream (`Record::Verification`).
- **Validation:** the authority's own; `subject` a DID other than the authority's; `handle` a handle; `displayName` and `createdAt` required. The PDS validates the native schema on write. Anyone else's verification in the space is refused.
- **Who sees it:** the space's audience, through `can_view_record`; in a community, only through the community's app.
- **Meaning:** a vouch from the authority to that audience. As upstream, a reader treats it as a verification only from a verifier it trusts, and only while the subject's current public handle and display name match the record. Otherwise it may show it as a plain vouch ("vouched for by …"), and only to the audience. A private account's public profile is a stub, so with no public display name a verification of it shows as a plain vouch.
- **Revoking:** delete the record.

### Hidden feed generators

`tools.umbrae.feedGenerator {service, displayName, description?, descriptionFacets?, avatar?, contentMode?, labels?, createdAt}` (`Record::FeedGenerator`): the Umbrae equivalent of `app.bsky.feed.generator`. `service` is a `did#serviceId` service ref; `displayName` 1 to 24 graphemes; the avatar png, jpeg or webp, at most 1 MB. `acceptsInteractions` is left out, since `sendInteractions` is for the public AppView.

**Which service may answer** (`generator_service_ok(generator, state)`). The generator is a reader of the audience, and Umbrae admits no new reader for it:
- **in a community:** the community's own app, the only reader. A generator naming any other service is unavailable, and clients don't call it;
- **in an everyone space:** the published policy's `managingApp`, the only app that knows who is admitted;
- **in a group or followers space:** an app the authority admits. It reads the space through a member's delegation, within `allowedApps` when set. A service that can't read the space has nothing to serve.

**Serving it:** `tools.umbrae.feed.getFeedSkeleton {feed, cursor?, limit?}` → `{feed: [{post}], cursor?}`, mirroring upstream's.
- The viewer's client calls it through its PDS, with `atproto-proxy` set to `service` and service auth (`iss` the viewer, `aud` the service, `lxm` the method).
- `feed` is the generator record's `at:space` URI. The service answers only if the viewer may see that record; otherwise `UnknownFeed`, the same as for a feed that doesn't exist.
- It lists only posts the viewer may see: hidden posts of the same audience, or public posts. Ranking is its own. It honors each author's public `app.bsky.actor.contentVisibilityDeclaration`, as any generator would.
- The client hydrates the posts by URI: group and followers posts with `tools.umbrae.space.getRecords` at its serving app, everyone posts with `tools.umbrae.space.getRecords` at the space's `managingApp`, and community posts with `tools.umbrae.community.getRecords` at the community's app.

**Known limit:** calling a generator shows the viewer's DID, and that it can see the generator record, to the service the authority named. That's the authority's choice, as admitting any app is.

## Takedowns

A space's authority takes a record in its space down with an in-space label: a `com.atproto.label.record` with `val` `!takedown`, in its own repo, naming the record. In Umbrae spaces it's always honored (`apply_takedowns`):

| Space | Whose `!takedown` counts | What it means |
|---|---|---|
| a group, followers, everyone | the owner | the owner removes a member's reply, like, repost or quote from their space; the member's repo keeps it |
| a community space | the writer, and the community's named labeler | the writer's own works like deleting; the labeler's is the community's takedown (see [Communities](communities.md#moderation)) |
| only-me, the profile, a labeler space, a shared list | ignored | the owner deletes or edits instead |

- **For everyone:** a taken-down record leaves every view, its author's included. It shows as unavailable wherever it's referenced (`referenced_post`, the quoted-post rule), and counts, feeds and notifications drop it like a deleted record.
- **Reversible:** the app keeps the record; deleting the label brings it back.
- **Any collection,** in the label's own space. One naming another space, an account or the space itself is ignored, and so is one with `neg: true`.
- **Anyone else's `!takedown`,** beyond the table, is an ordinary label value. It counts only from a label writer the reader trusts ([Private labelers](labelers.md#whose-labels-count)), and never takes a record down.

Labels on group and followers posts stay in the labeler space. See [Labels in the subject's space](labelers.md#labels-in-the-subjects-space).
