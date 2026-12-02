//! Umbrae: hidden posts and private labelers on atproto spaces.
//!
//! A hidden post is a `tools.umbrae.post` record in a space whose authority
//! is the author. A group is a memberspace with its member list published to
//! members only; only-me is a personalspace. The author's PDS (any host
//! that speaks spaces) stores the spaces, holds the member list and mints credentials.
//! Nothing here is a service: these are the rules every consumer applies.
//!
//! - [`space`]: the space and policy to create, and the check that a space
//!   is configured as Umbrae expects.
//! - [`placement`]: which space a reply or like goes into, and the check that
//!   a public record never points at a hidden one.
//! - [`access`]: who may see a space, its member list and its records.
//! - [`community`]: communities, feeds, placeholders, legacy profile copies
//!   and list subscriptions.
//! - [`profile`]: the one hidden profile and the audiences it lists.
//! - [`list`]: how a mod list applies: the action its subscription chooses.
//! - [`labeler`]: private labelers: the space, its policy and readers,
//!   label signatures, and which labels are in effect, in the labeler
//!   space or in the subject's own space; and `!takedown`.
//! - [`private`]: private accounts: who passes the owner's rules, which
//!   interactions count, and what stays inside when going public.
//! - [`notify`]: new-post notifications: the owner's choice in
//!   `tools.umbrae.notificationPrefs`, its history, the levels a client sends
//!   with `putPreferences`, and which posts it lets through.
//! - [`notification`]: `tools.umbrae.notification.*` for community and
//!   Umbrae spaces: who a record notifies, and the live check.
//! - [`app`]: the rules every app method follows (admission, not found,
//!   paging with sealed cursors, ordering), community and space reading:
//!   which spaces an app serves to whom, served values with unfollowable
//!   references removed (the private surface included), derived roots, who
//!   may reply, and the bounded unread count.
//! - [`handoff`]: `tools.umbrae.space.putDelegations`, the delegation
//!   handoff: which spaces an app takes from whom, withdraws, and `wanted`.
//!
//! Record validation lives in `umbrae-lexicons`; protocol primitives in
//! `umbrae-core`.

pub mod access;
pub mod app;
pub mod community;
pub mod handoff;
pub mod labeler;
pub mod list;
pub mod notification;
pub mod notify;
pub mod placement;
pub mod private;
pub mod profile;
pub mod space;

pub use access::{Members, SpaceState, Tri, ViewContext};
pub use umbrae_lexicons::{LABELER_SPACE_TYPE, PRIVATE_SPACE_TYPE, SPACE_TYPE};
