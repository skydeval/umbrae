# umbrae

[![crates.io](https://img.shields.io/crates/v/umbrae.svg?cacheSeconds=600)](https://crates.io/crates/umbrae)
[![docs.rs](https://img.shields.io/docsrs/umbrae)](https://docs.rs/umbrae)
[![MSRV 1.88](https://img.shields.io/badge/MSRV-1.88-blue.svg)](https://www.rust-lang.org)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://mozilla.org/MPL/2.0/)

Rust crates for [Umbrae](https://github.com/skydeval/umbrae): hidden posts, private accounts, communities and private labelers on [atproto spaces](https://atproto.com/specs/space).

Umbrae isn't a server. It's lexicons, rules and protocol code that clients, PDSes and serving apps share. These crates are the reference for those rules. They're tested against two spaces PDS implementations: Bluesky's reference PDS (bluesky-social/atproto at `209184efa7`, the spaces beta) and atproto-crates' atproto-pds.

| Crate | Docs | What |
|---|---|---|
| [`umbrae-core`](https://crates.io/crates/umbrae-core) | [docs.rs](https://docs.rs/umbrae-core) | atproto spaces primitives, with no I/O: space URIs, DRISL and CIDs, commits and LtHash, STAR archives, KEM secrets, HTTP message signatures and MACs, credentials and delegation tokens, sealed paging cursors, `space:` OAuth scopes, the baseline policies |
| [`umbrae-lexicons`](https://crates.io/crates/umbrae-lexicons) | [docs.rs](https://docs.rs/umbrae-lexicons) | the `tools.umbrae.*` lexicons, and validation for every record type |
| [`umbrae`](https://crates.io/crates/umbrae) | [docs.rs](https://docs.rs/umbrae) | the rules: which space a record goes into, who may see what, the policy each space must have, and what an app's methods serve and take |
| [`umbrae-sync`](https://crates.io/crates/umbrae-sync) | [docs.rs](https://docs.rs/umbrae-sync) | syncing spaces as an admitted app, over a transport the caller supplies |

The design, and the rules every client, PDS and serving app follows, are in [`docs/design/`](https://github.com/skydeval/umbrae/tree/main/docs/design). Releases are listed in the [changelog](https://github.com/skydeval/umbrae/blob/main/CHANGELOG.md).

Before 1.0, a minor version bump means a breaking change and a patch means a compatible one, as Cargo treats them.

Licensed under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).
