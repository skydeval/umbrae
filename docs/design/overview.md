# Overview

## The model

**The space is the audience.**
- An author keeps one space for each group of people they post to, such as "close friends", plus one **only-me** space for themselves.
- A post goes into exactly one space, and whoever may read that space may read the post. Nobody else can.

| Piece | Role |
|---|---|
| The author's PDS | stores the space repos and the member list; issues credentials; enforces reads |
| Each member's PDS | stores that member's own records in the space (their replies, likes, reposts) |
| A serving app | an app the space admits: it syncs spaces, builds views, and applies Umbrae's view rules |
| A client, such as [Zenith](https://atzenith.social) | composes posts, manages groups and members, shows views |
| The `umbrae` crates | the rules all of these share |

Umbrae has **no server of its own**. Everything lives in standard space repos under standard wire names. So hidden posts work on any PDS that implements spaces: the reference PDS, or [Aurora-Locus](https://github.com/dollspace-gay/Aurora-Locus). They also move with the account between PDSes.

## What spaces protect, and what they don't

Spaces are **access control, not encryption**:
- **Who can read, and how it's enforced:** the PDS checks every read. Readers need a short-lived signed credential, issued only to members, through apps the space admits. Knowing a space's address gets you nothing.
- **Who sees plaintext:** the PDS operator and every admitted app see what they handle.
- **Removed members:** removing a member stops future reads. Anything they already fetched stays with them, and a credential they already hold lasts until it expires (at most an hour).

## Moderation

Hidden means hidden from the public and from people outside the audience, **not from the community's moderators**:
- A hidden-post protocol mustn't become a place where anything can be posted unseen.
- The serving app makes hidden posts available to the community's moderation service. Hidden profiles reach moderation the same way, with the audiences they're shown to.
- Moderators are never added to a space's member list automatically. Authors can't opt out, and the community's terms cover it.
- The serving app's moderators may see private accounts through its moderation paths.

## Takedowns

Two sets of rules apply, and they stay apart.

- **Spaces in general**, any space type a serving app serves:
  - **The authority's `!takedown`:** a `com.atproto.label.record` with `val` `!takedown` in the authority's repo, naming a record in that space, takes the record out of the app's views for everyone, its author included. The app keeps the record, and deleting the label brings it back. It applies to any collection; one naming another space, an account or the space itself is ignored, and so is one with `neg: true`.
  - **Whose:** the authority's only. Another writer's `!takedown` is an ordinary label value, which an app may honor from labelers it trusts.
  - **A switch:** honoring it is a per-space-type setting in the serving app's spaces configuration, on by default. This covers `tools.umbrae.private`.
  - **Infrastructure takedowns** stay where the spaces spec puts them: a PDS takes down accounts and blobs, a space host authorities, an AppView accounts, spaces and records.
- **Umbrae spaces** (`tools.umbrae.space`): the authority's `!takedown` is always honored, not a setting, and in a community space the community's named labeler's counts too. See [Takedowns](hidden-posts.md#takedowns).

Moderators and the community's labeler service take content down at the serving app, through its moderation paths.

## Space URIs

Space URIs follow the spaces spec:

| What | Form |
|---|---|
| A space (the lexicon `space-ref` format) | `at:space/{spaceDid}/{spaceType}/{skey}` |
| A record in a space | `at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}` |

- **Strict parsing:** only these two lengths, a lowercase `at:space/` prefix, DIDs (never handles) in both DID slots, and no query, fragment, empty segment or trailing slash.
- **The legacy form:** `at://{spaceDid}/space/...` is not a valid space URI, and parsing refuses it. The leak checks treat it as one, since it names hidden data. The PDS refuses it too: a space parameter in the legacy form is invalid.
- **Migration:** the PDS doesn't rewrite URIs stored inside record values, so records that hold the legacy form are dropped by validation until their authors rewrite them. `upgrade_space_uris` rewrites a record value in place, and the author puts it back at the same key.

## Hidden URIs never go public

A space URI has no public meaning, and naming one in public reveals that the record exists. So:
- **Public records:** no public record ever names a hidden one. Clients check every public write with `leaks_hidden` before sending it.
- **Inside a space:** a record names a hidden record only in the places the rules allow, such as a reply's parent or a like's subject. Those places always point within the same audience.

## Rules fail closed

- When a reader lacks the state needed to decide (a space's policy, its members, the post a label or bookmark points at), the answer is no.
- A record that fails validation is dropped from views. It's never an error for the whole space.
- "Unreadable" and "missing" look the same to the reader.
