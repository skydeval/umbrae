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

Each person writes into **their own repo** in the space. A member's reply, like or repost lives in their repo inside the author's space.

## Placement

| Record | Goes into |
|---|---|
| a reply to a hidden post | the parent's space (`reply_space`) |
| a hidden reply to a public post | whichever space the author picks |
| a like | the liked post's space (`like_space`) |
| a repost | the reposted post's space (`repost_space`) |
| a quote of a hidden post | the quoted post's space (`quote_space`) |
| a quote of a public record | whichever space the author picks |
| a bookmark | the owner's only-me space |

So a reply, like, repost or quote of a hidden post never reaches anyone outside that post's audience.

The placement helpers take the actor. **In a community**, everyone writes only into their own space: a reply, like, repost or quote of a post in a community space goes into the actor's own space for the same community (same type and key), whose audience is the same community. A reply that also quotes goes there too.

**In an everyone space**, interactions follow the post as in a group. Its managing app answers `checkAccess` with `read` and `write` for each account it admits, so their replies, likes and reposts there enter the writer set, and with `write` alone for the labelers it applies.

## Validation

`validate_record(uri, value)` applies the lexicon's constraints plus these rules. A record that fails is dropped. In a community space, "its own space" below means any space of the same type and key, so a record may name posts in other members' spaces for the same community, never another community's.

- **Replies:**
  - a hidden reply parent or root must be in the reply's own space;
  - a public parent needs a public root.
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
- **Only the two parties:** a third party gets the post, the placeholder or not found, as before. A hidden block gives it nothing new.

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
- The client hydrates the posts through its serving app, or a community's app, by URI.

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
