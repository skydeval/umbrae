# Lists and exemptions

The permissioned counterpart of `app.bsky.graph.list`.

## Records

| NSID | What |
|---|---|
| `tools.umbrae.list` | `{purpose: "mod" \| "curate", name, description?, avatar?, createdAt}` |
| `tools.umbrae.listitem` | `{subject: did, list?: <TID rkey>, createdAt}` |
| `tools.umbrae.listSubscription` | `{list: strongRef, action?: "mute" \| "block", createdAt}`, in the subscriber's only-me |
| `tools.umbrae.exemption` | `{subject: did, kind, createdAt}` |

`name` is 1–64 graphemes and `description` at most 300, as in `app.bsky.graph.list`.

## Purpose

- **`mod`** is a moderation list, **`curate`** a curation list.
- **Whether a mod list mutes or blocks** is chosen by whoever applies it, in their own subscription (below). The list itself doesn't say.
- **Legacy `block` and `mute`** still validate. They read as mod lists with that value as their **default action** (`Purpose::Block`, `Purpose::Mute`).
- **New lists** are written with `mod` or `curate` only.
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
- Only the owner, and the apps they delegate to, can read them.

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
  - a shared list: rkey `self` in a `tools.umbrae.listSpace` space with a TID key, by its authority. Subscribing doesn't make anyone a member: the owner still adds subscribers.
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
- the `self` record of any shared list space, including lists the owner subscribes to. That reveals nothing, because only-me is readable only by its owner.

## Hidden URIs

- `subject` and `labeler` are DIDs.
- A list or entry never names a hidden record.
- A subscription names one only in `list`.
- An exemption names one only in `kind.list`.

## Applying them

The client applies lists and exemptions in its own moderation step. Enforcing hidden block lists on the serving side is a separate design.
