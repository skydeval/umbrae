# umbrae

[![crates.io](https://img.shields.io/crates/v/umbrae.svg?cacheSeconds=600)](https://crates.io/crates/umbrae)
[![docs.rs](https://img.shields.io/docsrs/umbrae)](https://docs.rs/umbrae)
[![MSRV 1.88](https://img.shields.io/badge/MSRV-1.88-blue.svg)](https://www.rust-lang.org)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://mozilla.org/MPL/2.0/)

Hidden posts for the [Zenith](https://atzenith.social) client, built on [atproto spaces](https://atproto.com/specs/space).

Zenith has three kinds of post:

| Kind | Where it lives |
|---|---|
| Public | the account's public repo, on the firehose |
| [Kryphocron](https://github.com/skydeval/kryphocron) | encoded posts |
| **Umbrae** | hidden posts, in atproto spaces |

Umbrae posts live in a space repo on the author's own PDS. They never go into the public repo, the firehose or a relay. Only the people the author chose, and the apps the space admits, can read them. They're the account's own space data, so they move with it when it migrates to another PDS.

Spaces give access control, not confidentiality: the PDS and the apps a space admits can read what they handle. That's what lets a community's moderators see hidden posts. A hidden post protocol shouldn't be a place where anything goes.

Umbrae isn't a server. It's lexicons, rules and protocol code that clients, PDSes and serving apps share.

## What's in it

- **Hidden posts:** posts, replies, likes, reposts and same-group quotes. One space per audience (a group, or only-me).
- **Bookmarks** of hidden posts, kept in only-me.
- **Private labelers:** labels readable only by admitted accounts, labels on hidden posts and accounts, and labels restricted to a permitted list.
- **Private accounts:** one switch moves an account's posts, reposts and likes into a private space that only its serving app reads, shown to whoever passes the owner's rules (approved followers, follows, mutuals or lists), and back again. Also an approved-followers audience, a hidden profile, hidden follows, and reply and quote gates.
- **Communities:** a membership kept by a managing app (a serving app, or a PDS that manages its own communities), with no account of its own. Each writer posts in their own space for it, the app is its only reader, and posts that leave show as placeholders. Also author-driven feeds, one profile shown to the audiences it lists, and shareable lists with subscriptions.
- **Hidden lists:** mod, curate and reference lists, personal (in only-me) or shared (subscribers can't see each other). Also exemptions from labels, labelers and lists.

The design is documented in [`docs/design/`](docs/design/README.md).

## Layout

The Rust workspace lives in `umbrae/`.

| Crate | What |
|---|---|
| `umbrae-core` | atproto spaces primitives, no I/O: space URIs, DRISL and CIDs, commits and LtHash, STAR archives, KEM secrets, HTTP message signatures and MACs, credentials and delegation tokens, `space:` OAuth scopes, the baseline policies |
| `umbrae-lexicons` | the `tools.umbrae.*` lexicons and record validation |
| `umbrae` | the rules: which space a record goes into, who may see what, and the policy each space must have |
| `umbrae-sync` | syncing spaces as an admitted app, over a transport the caller supplies |
| `umbrae-interop` | an interop harness against the reference spaces PDS |

Wire names follow the spaces spec exactly (`com.atproto.space.*` and the rest), so Umbrae data stays readable by any spaces-aware app and portable between any PDSes that implement spaces.

The lexicons are published for [Lexicon resolution](https://atproto.com/specs/lexicon) under `umbrae.tools`.

## Building

From `umbrae/`:

- `sh scripts/ci.sh`: formatting, clippy and tests.
- `sh scripts/interop.sh`: the interop run against the reference spaces PDS, bluesky-social/atproto at `209184efa7` (the spaces beta), as an image `sh scripts/build-reference-pds.sh` builds. `PDS_IMPL=crates` runs it against atproto-pds instead, `PDS_IMPL=alpha` against the reference PDS's spaces alpha image, `PDS_IMPL=locus` against an Aurora-Locus image (`aurora-locus:spaces-9c35079`, or `LOCUS_IMAGE`), and `PDS_IMPL=published` against the production PDS image `ghcr.io/bluesky-social/pds:0.4`, pinned by digest. It needs Docker.
- `TWO_PDS=1 sh scripts/interop.sh`: the two-PDS run. A second PDS, `pds2.interop.test`, joins the first on the same network, mock PLC and CA, both behind the TLS front end so they reach each other over HTTPS. `PDS2_IMPL` picks its implementation (by default `PDS_IMPL`'s), so pairs can be mixed, for example `TWO_PDS=1 PDS_IMPL=reference PDS2_IMPL=crates`. It runs only the flows that need two hosts: a group whose writer is on the other PDS, a private account whose approved follower replies from the other PDS, and an account with spaces and blobs moving from the first PDS to the second, with an app on `umbrae-sync` following it. The second PDS's log is kept in `interop-pds2.log`.
- `APP_IMPL=locus PDS_IMPL=locus sh scripts/interop.sh`: the app mode. Aurora-Locus is both the PDS and the Umbrae app (`did:web:pds.interop.test#umbrae_app`, from `aurora-locus:umbrae-715b500` or `LOCUS_IMAGE`, with `LOCUS_UMBRAE_APP=true`), and the harness is a real client calling the app over XRPC through each account's PDS session with `atproto-proxy`, and with service auth where a check needs it. It runs the community and private-account scenarios against the app's lexicon answers: membership, `registerSpace`, the reading methods, `putDelegations`, notifications, the reply ban, `checkAccess` rules 1 to 5 and 4a, and a private account from `register` to `unregister`. The harness serves the AppView stub the app reads the public graph from (`app.bsky.graph.getRelationships`, at `did:web:client.interop.test`), and sets up communities and members with the node's admin CLI through request files the script runs with `docker exec`.
- `INTEROP_PREFIX` (default `umbrae-interop`) names the run's Docker network, containers and cargo volumes, so runs with different prefixes don't collide. Their PDS logs are kept as `interop-PREFIX-pds.log` (`interop-pds.log` for the default).

## Versioning

[Semantic versioning](https://semver.org/), with Cargo's pre-1.0 rule: a minor bump (0.x.0) is a breaking change, and a patch (0.x.y) is compatible. The public record and change enums are `#[non_exhaustive]`, so new record types can arrive in a patch. See [CHANGELOG.md](CHANGELOG.md).

## License

[MPL-2.0](LICENSE)
