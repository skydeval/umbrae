# Umbrae design

How Umbrae uses [atproto spaces](https://atproto.com/specs/space) (the spec; [guide](https://atproto.com/guides/spaces)), and the rules every client, PDS and serving app follows. The code in `umbrae/` is the reference for these rules, and these docs explain them.

| Doc | What |
|---|---|
| [Overview](overview.md) | the model, who does what, what spaces do and don't protect, and takedowns |
| [Hidden posts](hidden-posts.md) | groups and only-me, posts, replies, likes, reposts, quotes, bookmarks, new-post notifications; where each goes and who sees it |
| [Private labelers](labelers.md) | hidden labels, labels on hidden posts, restricted labels, label keys, and labels in the subject's own space |
| [Lists and exemptions](lists.md) | personal and shared hidden lists, and exemptions |
| [Private accounts](private-accounts.md) | the private space, the rules, moving in and out, the serving app, the public face |
| [Followers, profiles, follows and gates](accounts.md) | the followers audience, the hidden profile, hidden follows, reply and quote gates |
| [Communities, feeds and audiences](communities.md) | communities kept by a managing app, each writer's own space, placeholders, feeds, one profile for many audiences, shareable lists and subscriptions |
| [Clients and apps](clients-and-apps.md) | OAuth scopes, reading and syncing spaces, blobs, moving between PDSes, lexicon resolution, versioning |

Spaces are still in development upstream. Where the spec changes, Umbrae follows it.
