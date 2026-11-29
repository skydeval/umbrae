# Lists and exemptions

The permissioned counterpart of `app.bsky.graph.list`.

## Records

| NSID | What |
|---|---|
| `tools.umbrae.list` | `{purpose: "mod" \| "curate" \| "reference", name, description?, descriptionFacets?, labels?, avatar?, createdAt}` |
| `tools.umbrae.starterpack` | `{name, description?, descriptionFacets?, list: <TID rkey>, feeds?, createdAt}`, by an audience space's authority |
| `tools.umbrae.listOptOut` | `{subject: strongRef, createdAt}`, leaving a reference list's presentation |
| `tools.umbrae.listitem` | `{subject: did, list?: <TID rkey>, createdAt}` |
| `tools.umbrae.listSubscription` | `{list: strongRef, action?: "mute" \| "block", createdAt}`, in the subscriber's only-me |
| `tools.umbrae.exemption` | `{subject: did, kind, createdAt}` |

`name` is 1–64 graphemes and `description` at most 300, as in `app.bsky.graph.list`. `descriptionFacets` (rich-text facets) and `labels` (self-labels) are as upstream; they're checked, and like everything in a list they may not name a hidden record.

## Purpose

- **`mod`** is a moderation list, **`curate`** a curation list.
- **Whether a mod list mutes or blocks** is chosen by whoever applies it, in their own subscription (below). The list itself doesn't say.
- **Legacy `block` and `mute`** still validate. They read as mod lists with that value as their **default action** (`Purpose::Block`, `Purpose::Mute`).
- **`reference`** is a list of actors used only for reference, such as within a starter pack (`Purpose::Reference`). It isn't applied as moderation and isn't read as a feed. It extends the lexicon's `purpose` enum, so readers older than 0.10.6 refuse such a list, which fails closed.
- **New lists** are written with `mod`, `curate` or `reference` only.
- **A legacy list keeps its purpose on every edit** (a rename, a new picture, a new description). Clients show it as a mod list, with its default as the suggested action. Rewriting it to `mod` would turn it off for subscribers who have no `action`, which the owner can't fix.

## Pictures

- **`avatar`** is a blob: png, jpeg or webp, at most 1 MB, as on public lists. It's uploaded to the owner's PDS with `uploadBlob`, and the list record in its space names it.
- **Who sees it:** the list's readers, through that space's `getBlob`:
  - only-me: the owner;
  - a shared list space: its subscribers, with their own credential;
  - a group: its members;
  - the owner's community space: members, through the community's app;
  - the owner's everyone space: its audience.
- **Never public:** public `getBlob` refuses it.
- **Scoped to the space:** space `getBlob` serves only blobs a record in that space names, so a picture is readable exactly where a list naming it lives. Reusing one blob in two lists shows it to both audiences.

## Personal lists

These live in the owner's **only-me** space, written by the owner with TID keys:
- A list is a `tools.umbrae.list` at a TID rkey.
- Each entry is a `tools.umbrae.listitem` whose `list` field is that list's rkey.
- Only the owner, and the apps they delegate to, can read them. By convention the owner delegates only-me only to its own serving app, never to a community app: a credential reads the whole space.

## Shared lists

A shared list is its own space, type `tools.umbrae.listSpace`, key a TID, with the owner as authority.

- **Records:**
  - the list record at rkey `self`;
  - entries with TID keys and no `list` field;
  - only the owner's records count (`validate_list_record`).
- **Policy (`list_policy`, `check_list_policy`):** a memberspace, not public, with the policy published and the **member list unpublished**.
- **Subscribers:**
  - they're read-only members (`subscriber()`), so they can't see each other;
  - only the owner can list them (`com.atproto.memberspace.listMembers` is authority-only).
- **Who can join:** shared lists are **invite-only**, because only the owner can add members. A request to subscribe is the app's business. It must never appear in a public record or post, because that would name the list's space.
- **No app serves list spaces,** because the member list isn't published. A subscriber's client reads the list straight from the owner's PDS with the subscriber's own credential.
- **Writes by subscribers:** a subscriber's own PDS still accepts a write into their repo in the list space. The owner's PDS never counts them as a writer, so nobody reading the list sees that write.

## Applying a mod list

- **The action lives with the use.** A `tools.umbrae.listSubscription` in the applier's own only-me space names the list and carries `action`: `mute` or `block`. Any other value makes the subscription invalid. `action` is ignored for a curate list.
- **What a subscription may name:**
  - a `tools.umbrae.list` in a `tools.umbrae.space` space: only-me, a group, a community space or an everyone space;
  - a shared list: rkey `self` in a `tools.umbrae.listSpace` space with a TID key, by its authority. Subscribing doesn't make anyone a member: the owner still adds subscribers;
  - a public `app.bsky.graph.list`. Validation can't see a public list's purpose, so the client fetches the list itself and `umbrae::list::public_list_action(viewer, list_uri, purpose, subscriptions)` resolves it: `#modlist` applies the strongest `action`; `#curatelist`, `#referencelist` and anything else apply nothing. Readers older than 0.10.3 drop such a subscription, which fails closed.
- **The owner applies their own list the same way,** with a subscription to it in their own only-me. One record type covers every use.
- **A list nobody subscribes to applies to nobody,** its owner included. The owner's client subscribes the owner when it creates a mod list, with the action chosen in the dialog.
- **Asking first:** a client that finds a new shared mod list it's a member of, or subscribes to a mod list in a group or community, asks mute or block before it writes the subscription. Until then nothing applies.
- **Matching** is by the list's URI. The subscription's `cid` is the version subscribed to; readers ignore it, since every edit to the list changes it.
- **Resolution** (`umbrae::list::list_action`), for one viewer and one list:
  - **curate:** nothing;
  - **mod:** the strongest `action` among the viewer's subscriptions to it, `block` over `mute`; with none carrying an `action`, nothing;
  - **legacy `block` or `mute`:** each subscription counts as its `action`, or the default without one, and the strongest applies. With no subscription, the owner (the list record's author) applies the default, and so does a member of the list's list space, whose membership was their subscription before 0.10.0. Once the viewer writes a subscription, it rules.
- **Visibility first:** apply only a list the viewer may still see: `can_view_list_subscription` for a subscription, or the owner's own read. `list_action` doesn't check it.
- **Changing mute to block** is an edit to the subscription. Clients keep one subscription per list.

## Starter packs

`tools.umbrae.starterpack`, the Umbrae equivalent of `app.bsky.graph.starterpack`, at a TID.
- **Fields:** `name` 1 to 50 graphemes; `description` up to 300; `descriptionFacets`; `list`, the TID key of a `tools.umbrae.list` with purpose `reference` or `curate` in the same repo and space; `feeds`, up to 3 strong refs, each a `tools.umbrae.feedGenerator` in the pack's own space, or in a community a generator or `tools.umbrae.feed` in any space of the same community; `createdAt`.
- **Placement:** any audience space where shareable lists may live: a group, followers, the writer's own community space or the everyone space. Never only-me, since nobody else reads it, and never a list space, since nobody can join it there.
- **Who writes:** the space's authority only; in a community, the writer in their own space.
- **Visibility:** the space's audience; in a community, only through the community's app. Its list's entries show only to viewers who may see the list, and accounts that opted out aren't shown (`umbrae::list::starterpack_accounts`).
- **Using it:** "follow all" writes ordinary follows and grants no membership of anything. A hidden follow may carry `via` naming the pack. A public follow made from a hidden pack carries **no** `via`: a hidden URI never goes in a public record, and `leaks_hidden` refuses it.

## Opt-outs

`tools.umbrae.listOptOut {subject: strongRef, createdAt}`, at a TID: a request to be left out of a reference list's presentation, as `app.bsky.graph.referencelistoptout` for public lists.
- **What it names:** a `tools.umbrae.list` with purpose `reference`.
- **Where it goes:** in a group, followers or everyone space, the list's own space, in the opter's own repo, since members write there; in a community, the opter's own space for the same community. A reader-role member's community space isn't served, so they can't opt out there.
- **Who counts:** only an account that is on the list and may see it. Readers then leave it out of the starter pack's presentation.
- **Not for list spaces:** a subscriber's write there is never counted, and shared lists have no reference purpose.

## Exemptions

These live in the owner's only-me space. `kind` is one of:

| `$type` | Meaning |
|---|---|
| `tools.umbrae.exemption#label` `{labeler: did, val}` | ignore one label value from one labeler on this account |
| `tools.umbrae.exemption#labeler` `{labeler: did}` | ignore every label from that labeler on this account |
| `tools.umbrae.exemption#list` `{list: uri}` | don't apply one mod list to this account |

A `#list` exemption names one of these:
- a public `app.bsky.graph.list`;
- one of the owner's own personal lists;
- the `self` record of any shared list space, including lists the owner subscribes to. That reveals nothing, because only-me is read only by its owner and the serving app it delegates to.

## Hidden URIs

- `subject` and `labeler` are DIDs.
- A list or entry never names a hidden record.
- A subscription names one only in `list`.
- An exemption names one only in `kind.list`.

## Applying them

The client applies lists and exemptions in its own moderation step. Serving apps don't read subscriptions, so a `block` subscription to a mod list, hidden or public, only hides the list's accounts from the subscriber. Clients say so where they offer it.
