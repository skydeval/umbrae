//! Lexicons for Umbrae (hidden posts, private labelers and private
//! accounts), and the checks
//! a reader applies to records it syncs from a space.
//!
//! | NSID | What |
//! |---|---|
//! | `tools.umbrae.space` | the space type: one author's hidden posts for one group |
//! | `tools.umbrae.post` | a hidden post (the fields of `app.bsky.feed.post`) |
//! | `tools.umbrae.like` | a like of a hidden post |
//! | `tools.umbrae.group` | the group's name, written by the authority |
//! | `tools.umbrae.repost` | a repost of a hidden post, in that post's space |
//! | `tools.umbrae.bookmark` | a bookmark of a hidden post, in the author's only-me space |
//! | `tools.umbrae.list` | a hidden list (mod, curate or reference) |
//! | `tools.umbrae.listitem` | one account on a hidden list |
//! | `tools.umbrae.exemption` | don't apply a label, labeler or list to one account |
//! | `tools.umbrae.profile` | the hidden profile, for the audiences it lists |
//! | `tools.umbrae.follow` | a hidden follow |
//! | `tools.umbrae.threadgate` | who may reply to a hidden post, and hidden replies |
//! | `tools.umbrae.postgate` | detached and disabled quotes of a hidden post |
//! | `tools.umbrae.feed` | an author-driven feed in a community |
//! | `tools.umbrae.listSubscription` | a subscription to a list, in only-me |
//! | `tools.umbrae.notificationPrefs` | the owner's notification choices, at `self` in only-me |
//! | `tools.umbrae.listSpace` | the space type: one shared list |
//! | `tools.umbrae.labeler` | the space type: one private labeler |
//! | `tools.umbrae.label` | a label (the fields of `com.atproto.label.defs#label`) |
//! | `tools.umbrae.labelerProfile` | the labeler's name, description and images |
//! | `tools.umbrae.labelerPolicies` | label values and definitions, report scope |
//! | `tools.umbrae.labelerReasons` | report reasons, localized |
//! | `tools.umbrae.labelerAudience` | a permitted list for restricted labels |
//! | `tools.umbrae.private` | the space type: one private account's posts, reposts, likes and gates |
//! | `tools.umbrae.private.rules` | who may see a private account's records |
//! | `tools.umbrae.private.approval` | the owner approves one follower, in the private space |
//! | `tools.umbrae.private.declaration` | in the public repo: the account is private, and its serving app |
//!
//! A `tools.umbrae.space` space also holds `com.atproto.label.record`, the
//! spec's in-space labels ([`validate_space_label`]), and two native
//! records: `app.bsky.graph.block` in the owner's block space (key
//! `blocks`), a hidden block, and `app.bsky.actor.status` at `self` in the
//! profile space, a hidden status.
//!
//! Validation works on decoded DRISL maps, as they come out of a space
//! repo (STAR archive, `listRepoOps` or `getRecord`). Unknown fields are
//! allowed, as Lexicon evolution allows. A record that fails is dropped
//! from views; it is never an error for the space as a whole.

mod community;
mod delegation;
mod labeler;
mod list;
mod migrate;
mod prefs;
mod private;
mod social;
mod space_label;
mod validate;

pub use community::{
    community_skey, is_community_skey, CommunityRef, Feed, FeedGenerator, ListSubscription,
    MAX_FEEDS_PER_POST, MAX_FEED_AUTHORS,
};
pub use delegation::DelegationStatus;
pub use migrate::upgrade_space_uris;

pub use labeler::{
    is_public_subject, label_subject, validate_labeler_record, BlobRef, Label, LabelSubject,
    LabelerAudience, LabelerPolicies, LabelerProfile, LabelerReasons, LabelerRecord, Reason,
    ReasonGroup, ReasonStrings, RetiredKey,
};
pub use list::{
    validate_list_record, Exemption, ExemptionKind, List, ListAction, ListItem, ListOptOut,
    ListRecord, ListRef, Purpose, Starterpack, EXEMPTION_LABEL, EXEMPTION_LABELER, EXEMPTION_LIST,
};
pub use prefs::NotificationPrefs;
pub use private::{validate_private_record, Approval, PrivatePost, PrivateRecord, Rule, Rules};
pub use social::{
    Audience, Block, Follow, Postgate, Profile, ProfileLink, PronounSet, ReplyRule, Status,
    Threadgate, Verification, AUDIENCE_COMMUNITY, AUDIENCE_EVERYONE, AUDIENCE_FOLLOWERS,
    AUDIENCE_GROUP, AUDIENCE_PRIVATE, MAX_LINK_TITLE, MAX_PROFILE_AUDIENCES, MAX_PROFILE_LINKS,
    MAX_PRONOUN_FORMS, MAX_PRONOUN_SETS, RULE_DISABLE, RULE_FOLLOWER, RULE_FOLLOWING, RULE_LIST,
    RULE_MENTION,
};
pub use space_label::{validate_space_label, SpaceLabel, SpaceLabelSubject};
pub use validate::{
    validate_record, Bookmark, Group, Invalid, Like, Post, PublicUri, Record, Reply, Repost,
    StrongRef, Target,
};

pub const SPACE_TYPE: &str = "tools.umbrae.space";
pub const POST: &str = "tools.umbrae.post";
pub const LIKE: &str = "tools.umbrae.like";
pub const GROUP: &str = "tools.umbrae.group";
pub const BOOKMARK: &str = "tools.umbrae.bookmark";
pub const REPOST: &str = "tools.umbrae.repost";
pub const LIST: &str = "tools.umbrae.list";
pub const LISTITEM: &str = "tools.umbrae.listitem";
pub const EXEMPTION: &str = "tools.umbrae.exemption";
pub const PROFILE: &str = "tools.umbrae.profile";
pub const FOLLOW: &str = "tools.umbrae.follow";
pub const THREADGATE: &str = "tools.umbrae.threadgate";
pub const POSTGATE: &str = "tools.umbrae.postgate";
pub const FEED: &str = "tools.umbrae.feed";
pub const LIST_SUBSCRIPTION: &str = "tools.umbrae.listSubscription";
/// The owner's notification choices, at `self` in its only-me space.
pub const NOTIFICATION_PREFS: &str = "tools.umbrae.notificationPrefs";
/// The known values of `newPosts`. A missing record, a missing `newPosts`
/// or any other value means off.
pub const NEW_POSTS_OFF: &str = "off";
pub const NEW_POSTS_GROUPS: &str = "groups";
pub const NEW_POSTS_ALL: &str = "all";
/// The spec's in-space label, written into the subject's own space.
pub const SPACE_LABEL: &str = "com.atproto.label.record";
/// The label value by which a space's authority takes a record down.
pub const TAKEDOWN: &str = "!takedown";
/// Community membership methods, served by a community's managing app.
pub const COMMUNITY_GET: &str = "tools.umbrae.community.getCommunity";
pub const COMMUNITY_JOIN: &str = "tools.umbrae.community.join";
pub const COMMUNITY_LEAVE: &str = "tools.umbrae.community.leave";
pub const COMMUNITY_LIST_MEMBERS: &str = "tools.umbrae.community.listMembers";
pub const COMMUNITY_DECIDE: &str = "tools.umbrae.community.decide";
pub const COMMUNITY_INVITE: &str = "tools.umbrae.community.invite";
pub const COMMUNITY_REMOVE: &str = "tools.umbrae.community.remove";
pub const COMMUNITY_CANCEL_INVITATION: &str = "tools.umbrae.community.cancelInvitation";
pub const COMMUNITY_LIST_MINE: &str = "tools.umbrae.community.listMyCommunities";
pub const COMMUNITY_REGISTER_SPACE: &str = "tools.umbrae.community.registerSpace";
/// Community reading methods, served by a community's managing app.
pub const COMMUNITY_GET_TIMELINE: &str = "tools.umbrae.community.getTimeline";
pub const COMMUNITY_GET_FEED_POSTS: &str = "tools.umbrae.community.getFeedPosts";
pub const COMMUNITY_GET_POST_THREAD: &str = "tools.umbrae.community.getPostThread";
pub const COMMUNITY_LIST_INTERACTIONS: &str = "tools.umbrae.community.listInteractions";
pub const COMMUNITY_LIST_RECORDS: &str = "tools.umbrae.community.listRecords";
pub const COMMUNITY_GET_RECORDS: &str = "tools.umbrae.community.getRecords";
pub const COMMUNITY_GET_BLOB: &str = "tools.umbrae.community.getBlob";
/// The delegation handoff, served by any app that reads spaces on someone's
/// behalf.
pub const SPACE_PUT_DELEGATIONS: &str = "tools.umbrae.space.putDelegations";
/// Reading groups, followers, only-me and everyone spaces through an app
/// serving them.
pub const SPACE_DEFS: &str = "tools.umbrae.space.defs";
pub const SPACE_GET_TIMELINE: &str = "tools.umbrae.space.getTimeline";
pub const SPACE_GET_POST_THREAD: &str = "tools.umbrae.space.getPostThread";
pub const SPACE_LIST_INTERACTIONS: &str = "tools.umbrae.space.listInteractions";
pub const SPACE_LIST_RECORDS: &str = "tools.umbrae.space.listRecords";
pub const SPACE_GET_RECORDS: &str = "tools.umbrae.space.getRecords";
pub const SPACE_GET_BLOB: &str = "tools.umbrae.space.getBlob";
pub const SPACE_LIST_SPACES: &str = "tools.umbrae.space.listSpaces";
/// The space family's views' `$type`s, in `tools.umbrae.space.defs`.
pub const SPACE_POST_VIEW: &str = "tools.umbrae.space.defs#postView";
pub const SPACE_FEED_ITEM: &str = "tools.umbrae.space.defs#item";
pub const SPACE_THREAD_NODE: &str = "tools.umbrae.space.defs#threadNode";
pub const SPACE_VIEW: &str = "tools.umbrae.space.defs#spaceView";
/// Who may reply, as rule kinds: on community and space post views.
pub const REPLY_GATE: &str = "tools.umbrae.space.defs#replyGate";
/// One notifications surface at every app, for everything it serves.
pub const NOTIFICATION_LIST: &str = "tools.umbrae.notification.listNotifications";
pub const NOTIFICATION_GET_UNREAD_COUNT: &str = "tools.umbrae.notification.getUnreadCount";
pub const NOTIFICATION_UPDATE_SEEN: &str = "tools.umbrae.notification.updateSeen";
/// The caller's new-post level, for an app that doesn't read its only-me.
pub const NOTIFICATION_PUT_PREFERENCES: &str = "tools.umbrae.notification.putPreferences";
/// The conventional id of an app's Umbrae service entry: an app new to
/// Umbrae serves every `tools.umbrae.*` app method at `#umbrae_app`. A
/// service ref names whatever id the app publishes, and clients use the ref
/// as given.
pub const APP_SERVICE_ID: &str = "umbrae_app";
/// The error every app method may answer (403): the app doesn't serve this
/// account at all, bans included.
pub const NOT_ADMITTED: &str = "NotAdmitted";
/// Shared community definitions: `#communityRef`, `#unavailablePost`,
/// `#blockedPost` and the reading views.
pub const COMMUNITY_DEFS: &str = "tools.umbrae.community.defs";
/// The reading views' `$type`s, in `tools.umbrae.community.defs`.
pub const POST_VIEW: &str = "tools.umbrae.community.defs#postView";
pub const EMBEDDED_POST: &str = "tools.umbrae.community.defs#embeddedPost";
pub const REPLY_CONTEXT: &str = "tools.umbrae.community.defs#replyContext";
pub const DETACHED_POST: &str = "tools.umbrae.community.defs#detachedPost";
pub const FEED_ITEM: &str = "tools.umbrae.community.defs#item";
pub const REASON_REPOST: &str = "tools.umbrae.community.defs#reasonRepost";
pub const THREAD_NODE: &str = "tools.umbrae.community.defs#threadNode";
/// The shared record and not-found items, as unions name them.
pub const RECORD_VIEW: &str = "tools.umbrae.private.getRecords#record";
pub const NOT_FOUND_VIEW: &str = "tools.umbrae.private.getRecords#notFound";
/// The placeholder a community app shows for a post the viewer can't see.
pub const UNAVAILABLE_POST: &str = "tools.umbrae.community.defs#unavailablePost";
/// The block notice for a hidden post, shown to the two parties of a block,
/// hidden or public, where the block is the only thing hiding the post.
pub const BLOCKED_POST: &str = "tools.umbrae.community.defs#blockedPost";
/// Reading a hidden profile through the viewer's serving app.
pub const ACTOR_GET_PROFILE: &str = "tools.umbrae.actor.getProfile";
pub const ACTOR_GET_PROFILE_BLOB: &str = "tools.umbrae.actor.getProfileBlob";
/// Up to 25 hidden profiles at once, each as `getProfile` answers it.
pub const ACTOR_GET_PROFILES: &str = "tools.umbrae.actor.getProfiles";
/// The hidden blocks between the viewer and some accounts, either way, from
/// the block spaces a serving app holds.
pub const ACTOR_GET_RELATIONSHIPS: &str = "tools.umbrae.actor.getRelationships";
/// The followers space's key: a private account's approved followers.
pub const FOLLOWERS_SKEY: &str = "followers";
/// An account's "everyone with Umbrae" space key.
pub const EVERYONE_SKEY: &str = "everyone";
/// An account's profile space key: the one space that holds its hidden
/// profile. It has no members; the owner reads it as authority, and the
/// serving app on the owner's delegation, showing the profile to the
/// audiences it lists.
pub const PROFILE_SKEY: &str = "profile";
/// The space type of a shared list.
pub const LIST_SPACE_TYPE: &str = "tools.umbrae.listSpace";
/// The record key for singletons, and the labeler space's key.
pub const SELF_RKEY: &str = "self";
/// The group record's only record key.
pub const GROUP_RKEY: &str = SELF_RKEY;

pub const LABELER_SPACE_TYPE: &str = "tools.umbrae.labeler";
pub const LABEL: &str = "tools.umbrae.label";
pub const LABELER_PROFILE: &str = "tools.umbrae.labelerProfile";
pub const LABELER_POLICIES: &str = "tools.umbrae.labelerPolicies";
pub const LABELER_REASONS: &str = "tools.umbrae.labelerReasons";
pub const LABELER_AUDIENCE: &str = "tools.umbrae.labelerAudience";

/// The space type of a private account: one per account, at key `self`.
pub const PRIVATE_SPACE_TYPE: &str = "tools.umbrae.private";
pub const PRIVATE_RULES: &str = "tools.umbrae.private.rules";
/// The owner's approval of one follower, in its private space. Not in
/// [`PRIVATE_COLLECTIONS`]: no public alias names one, and it stays in the
/// space when the owner goes public.
pub const PRIVATE_APPROVAL: &str = "tools.umbrae.private.approval";
pub const PRIVATE_DECLARATION: &str = "tools.umbrae.private.declaration";
/// Private-account methods, served by the account's serving app.
pub const PRIVATE_REGISTER: &str = "tools.umbrae.private.register";
pub const PRIVATE_UNREGISTER: &str = "tools.umbrae.private.unregister";
pub const PRIVATE_REQUEST_FOLLOW: &str = "tools.umbrae.private.requestFollow";
pub const PRIVATE_WITHDRAW_REQUEST: &str = "tools.umbrae.private.withdrawRequest";
/// A follower stops following: none of the owner's approvals of it count
/// until it requests again.
pub const PRIVATE_UNFOLLOW: &str = "tools.umbrae.private.unfollow";
pub const PRIVATE_LIST_REQUESTS: &str = "tools.umbrae.private.listRequests";
pub const PRIVATE_GET_ACCESS: &str = "tools.umbrae.private.getAccess";
pub const PRIVATE_LIST_RECORDS: &str = "tools.umbrae.private.listRecords";
pub const PRIVATE_GET_RECORDS: &str = "tools.umbrae.private.getRecords";
pub const PRIVATE_LIST_INTERACTIONS: &str = "tools.umbrae.private.listInteractions";
pub const PRIVATE_GET_BLOB: &str = "tools.umbrae.private.getBlob";
/// Which of up to 100 accounts are private here and admit the caller now.
pub const PRIVATE_GET_ADMITTING: &str = "tools.umbrae.private.getAdmitting";
/// The caller's private Following timeline at one serving app.
pub const PRIVATE_GET_TIMELINE: &str = "tools.umbrae.private.getTimeline";
/// A thread around a post held in a private space: plain assembly, gates
/// the client's.
pub const PRIVATE_GET_POST_THREAD: &str = "tools.umbrae.private.getPostThread";
/// The private thread's own views.
pub const PRIVATE_THREAD_NODE: &str = "tools.umbrae.private.getPostThread#threadNode";
pub const PRIVATE_THREAD_POST: &str = "tools.umbrae.private.getPostThread#threadPost";
pub const PRIVATE_PUBLIC_POST: &str = "tools.umbrae.private.getPostThread#publicPost";
/// The native move, served by a PDS for the authenticated account.
pub const PRIVATE_MOVE: &str = "tools.umbrae.private.move";
/// The rule types of `tools.umbrae.private.rules`.
pub const PRIVATE_RULE_APPROVED_FOLLOWERS: &str = "tools.umbrae.private.rules#approvedFollowers";
pub const PRIVATE_RULE_FOLLOWING: &str = "tools.umbrae.private.rules#following";
pub const PRIVATE_RULE_MUTUALS: &str = "tools.umbrae.private.rules#mutuals";
pub const PRIVATE_RULE_LIST: &str = "tools.umbrae.private.rules#list";

/// The native collections a private space holds.
pub const BSKY_POST: &str = "app.bsky.feed.post";
pub const BSKY_REPOST: &str = "app.bsky.feed.repost";
pub const BSKY_LIKE: &str = "app.bsky.feed.like";
pub const BSKY_THREADGATE: &str = "app.bsky.feed.threadgate";
pub const BSKY_POSTGATE: &str = "app.bsky.feed.postgate";
/// A public list, as a `#list` rule names it.
pub const BSKY_LIST: &str = "app.bsky.graph.list";
/// A hidden block: the native record, in the owner's block space.
pub const BSKY_BLOCK: &str = "app.bsky.graph.block";
/// A hidden status: the native record, at `self` in the profile space.
pub const BSKY_STATUS: &str = "app.bsky.actor.status";
/// The one status value readers show; they show no other.
pub const STATUS_LIVE: &str = "app.bsky.actor.status#live";
/// A hidden verification: the native record, by an audience space's
/// authority.
pub const BSKY_VERIFICATION: &str = "app.bsky.graph.verification";
/// A hidden feed generator, served by `tools.umbrae.feed.getFeedSkeleton`.
pub const FEED_GENERATOR: &str = "tools.umbrae.feedGenerator";
/// A hidden starter pack.
pub const STARTERPACK: &str = "tools.umbrae.starterpack";
/// Leaving a hidden reference list's presentation.
pub const LIST_OPT_OUT: &str = "tools.umbrae.listOptOut";
/// A hidden feed generator's skeleton, at the service it names.
pub const FEED_GET_SKELETON: &str = "tools.umbrae.feed.getFeedSkeleton";
/// The block space's key: the owner's hidden blocks, and nothing else.
pub const BLOCKS_SKEY: &str = "blocks";
/// The collections of a private space that a public alias may name: the
/// native ones and the rules. The space type also lists
/// [`PRIVATE_APPROVAL`] and [`SPACE_LABEL`].
pub const PRIVATE_COLLECTIONS: [&str; 6] = [
    BSKY_POST,
    BSKY_REPOST,
    BSKY_LIKE,
    BSKY_THREADGATE,
    BSKY_POSTGATE,
    PRIVATE_RULES,
];

/// Every Umbrae lexicon document, by NSID.
pub const LEXICONS: &[(&str, &str)] = &[
    (
        SPACE_TYPE,
        include_str!("../lexicons/tools/umbrae/space.json"),
    ),
    (POST, include_str!("../lexicons/tools/umbrae/post.json")),
    (LIKE, include_str!("../lexicons/tools/umbrae/like.json")),
    (GROUP, include_str!("../lexicons/tools/umbrae/group.json")),
    (REPOST, include_str!("../lexicons/tools/umbrae/repost.json")),
    (LIST, include_str!("../lexicons/tools/umbrae/list.json")),
    (
        LISTITEM,
        include_str!("../lexicons/tools/umbrae/listitem.json"),
    ),
    (
        EXEMPTION,
        include_str!("../lexicons/tools/umbrae/exemption.json"),
    ),
    (
        PROFILE,
        include_str!("../lexicons/tools/umbrae/profile.json"),
    ),
    (FOLLOW, include_str!("../lexicons/tools/umbrae/follow.json")),
    (
        THREADGATE,
        include_str!("../lexicons/tools/umbrae/threadgate.json"),
    ),
    (
        POSTGATE,
        include_str!("../lexicons/tools/umbrae/postgate.json"),
    ),
    (FEED, include_str!("../lexicons/tools/umbrae/feed.json")),
    (
        FEED_GENERATOR,
        include_str!("../lexicons/tools/umbrae/feedGenerator.json"),
    ),
    (
        STARTERPACK,
        include_str!("../lexicons/tools/umbrae/starterpack.json"),
    ),
    (
        LIST_OPT_OUT,
        include_str!("../lexicons/tools/umbrae/listOptOut.json"),
    ),
    (
        FEED_GET_SKELETON,
        include_str!("../lexicons/tools/umbrae/feed/getFeedSkeleton.json"),
    ),
    (
        LIST_SUBSCRIPTION,
        include_str!("../lexicons/tools/umbrae/listSubscription.json"),
    ),
    (
        NOTIFICATION_PREFS,
        include_str!("../lexicons/tools/umbrae/notificationPrefs.json"),
    ),
    (
        LIST_SPACE_TYPE,
        include_str!("../lexicons/tools/umbrae/listSpace.json"),
    ),
    (
        BOOKMARK,
        include_str!("../lexicons/tools/umbrae/bookmark.json"),
    ),
    (
        LABELER_SPACE_TYPE,
        include_str!("../lexicons/tools/umbrae/labeler.json"),
    ),
    (LABEL, include_str!("../lexicons/tools/umbrae/label.json")),
    (
        LABELER_PROFILE,
        include_str!("../lexicons/tools/umbrae/labelerProfile.json"),
    ),
    (
        LABELER_POLICIES,
        include_str!("../lexicons/tools/umbrae/labelerPolicies.json"),
    ),
    (
        LABELER_REASONS,
        include_str!("../lexicons/tools/umbrae/labelerReasons.json"),
    ),
    (
        LABELER_AUDIENCE,
        include_str!("../lexicons/tools/umbrae/labelerAudience.json"),
    ),
    (
        COMMUNITY_GET,
        include_str!("../lexicons/tools/umbrae/community/getCommunity.json"),
    ),
    (
        COMMUNITY_JOIN,
        include_str!("../lexicons/tools/umbrae/community/join.json"),
    ),
    (
        COMMUNITY_LEAVE,
        include_str!("../lexicons/tools/umbrae/community/leave.json"),
    ),
    (
        COMMUNITY_LIST_MEMBERS,
        include_str!("../lexicons/tools/umbrae/community/listMembers.json"),
    ),
    (
        COMMUNITY_DECIDE,
        include_str!("../lexicons/tools/umbrae/community/decide.json"),
    ),
    (
        COMMUNITY_INVITE,
        include_str!("../lexicons/tools/umbrae/community/invite.json"),
    ),
    (
        COMMUNITY_REMOVE,
        include_str!("../lexicons/tools/umbrae/community/remove.json"),
    ),
    (
        COMMUNITY_CANCEL_INVITATION,
        include_str!("../lexicons/tools/umbrae/community/cancelInvitation.json"),
    ),
    (
        COMMUNITY_LIST_MINE,
        include_str!("../lexicons/tools/umbrae/community/listMyCommunities.json"),
    ),
    (
        COMMUNITY_REGISTER_SPACE,
        include_str!("../lexicons/tools/umbrae/community/registerSpace.json"),
    ),
    (
        COMMUNITY_DEFS,
        include_str!("../lexicons/tools/umbrae/community/defs.json"),
    ),
    (
        COMMUNITY_GET_TIMELINE,
        include_str!("../lexicons/tools/umbrae/community/getTimeline.json"),
    ),
    (
        COMMUNITY_GET_FEED_POSTS,
        include_str!("../lexicons/tools/umbrae/community/getFeedPosts.json"),
    ),
    (
        COMMUNITY_GET_POST_THREAD,
        include_str!("../lexicons/tools/umbrae/community/getPostThread.json"),
    ),
    (
        COMMUNITY_LIST_INTERACTIONS,
        include_str!("../lexicons/tools/umbrae/community/listInteractions.json"),
    ),
    (
        COMMUNITY_LIST_RECORDS,
        include_str!("../lexicons/tools/umbrae/community/listRecords.json"),
    ),
    (
        COMMUNITY_GET_RECORDS,
        include_str!("../lexicons/tools/umbrae/community/getRecords.json"),
    ),
    (
        COMMUNITY_GET_BLOB,
        include_str!("../lexicons/tools/umbrae/community/getBlob.json"),
    ),
    (
        SPACE_PUT_DELEGATIONS,
        include_str!("../lexicons/tools/umbrae/space/putDelegations.json"),
    ),
    (
        SPACE_DEFS,
        include_str!("../lexicons/tools/umbrae/space/defs.json"),
    ),
    (
        SPACE_GET_TIMELINE,
        include_str!("../lexicons/tools/umbrae/space/getTimeline.json"),
    ),
    (
        SPACE_GET_POST_THREAD,
        include_str!("../lexicons/tools/umbrae/space/getPostThread.json"),
    ),
    (
        SPACE_LIST_INTERACTIONS,
        include_str!("../lexicons/tools/umbrae/space/listInteractions.json"),
    ),
    (
        SPACE_LIST_RECORDS,
        include_str!("../lexicons/tools/umbrae/space/listRecords.json"),
    ),
    (
        SPACE_GET_RECORDS,
        include_str!("../lexicons/tools/umbrae/space/getRecords.json"),
    ),
    (
        SPACE_GET_BLOB,
        include_str!("../lexicons/tools/umbrae/space/getBlob.json"),
    ),
    (
        SPACE_LIST_SPACES,
        include_str!("../lexicons/tools/umbrae/space/listSpaces.json"),
    ),
    (
        NOTIFICATION_LIST,
        include_str!("../lexicons/tools/umbrae/notification/listNotifications.json"),
    ),
    (
        NOTIFICATION_GET_UNREAD_COUNT,
        include_str!("../lexicons/tools/umbrae/notification/getUnreadCount.json"),
    ),
    (
        NOTIFICATION_UPDATE_SEEN,
        include_str!("../lexicons/tools/umbrae/notification/updateSeen.json"),
    ),
    (
        NOTIFICATION_PUT_PREFERENCES,
        include_str!("../lexicons/tools/umbrae/notification/putPreferences.json"),
    ),
    (
        ACTOR_GET_PROFILE,
        include_str!("../lexicons/tools/umbrae/actor/getProfile.json"),
    ),
    (
        ACTOR_GET_PROFILES,
        include_str!("../lexicons/tools/umbrae/actor/getProfiles.json"),
    ),
    (
        ACTOR_GET_PROFILE_BLOB,
        include_str!("../lexicons/tools/umbrae/actor/getProfileBlob.json"),
    ),
    (
        ACTOR_GET_RELATIONSHIPS,
        include_str!("../lexicons/tools/umbrae/actor/getRelationships.json"),
    ),
    (
        PRIVATE_SPACE_TYPE,
        include_str!("../lexicons/tools/umbrae/private.json"),
    ),
    (
        PRIVATE_RULES,
        include_str!("../lexicons/tools/umbrae/private/rules.json"),
    ),
    (
        PRIVATE_APPROVAL,
        include_str!("../lexicons/tools/umbrae/private/approval.json"),
    ),
    (
        PRIVATE_DECLARATION,
        include_str!("../lexicons/tools/umbrae/private/declaration.json"),
    ),
    (
        PRIVATE_REGISTER,
        include_str!("../lexicons/tools/umbrae/private/register.json"),
    ),
    (
        PRIVATE_UNREGISTER,
        include_str!("../lexicons/tools/umbrae/private/unregister.json"),
    ),
    (
        PRIVATE_MOVE,
        include_str!("../lexicons/tools/umbrae/private/move.json"),
    ),
    (
        PRIVATE_REQUEST_FOLLOW,
        include_str!("../lexicons/tools/umbrae/private/requestFollow.json"),
    ),
    (
        PRIVATE_WITHDRAW_REQUEST,
        include_str!("../lexicons/tools/umbrae/private/withdrawRequest.json"),
    ),
    (
        PRIVATE_UNFOLLOW,
        include_str!("../lexicons/tools/umbrae/private/unfollow.json"),
    ),
    (
        PRIVATE_LIST_REQUESTS,
        include_str!("../lexicons/tools/umbrae/private/listRequests.json"),
    ),
    (
        PRIVATE_GET_ACCESS,
        include_str!("../lexicons/tools/umbrae/private/getAccess.json"),
    ),
    (
        PRIVATE_LIST_RECORDS,
        include_str!("../lexicons/tools/umbrae/private/listRecords.json"),
    ),
    (
        PRIVATE_GET_RECORDS,
        include_str!("../lexicons/tools/umbrae/private/getRecords.json"),
    ),
    (
        PRIVATE_LIST_INTERACTIONS,
        include_str!("../lexicons/tools/umbrae/private/listInteractions.json"),
    ),
    (
        PRIVATE_GET_BLOB,
        include_str!("../lexicons/tools/umbrae/private/getBlob.json"),
    ),
    (
        PRIVATE_GET_ADMITTING,
        include_str!("../lexicons/tools/umbrae/private/getAdmitting.json"),
    ),
    (
        PRIVATE_GET_TIMELINE,
        include_str!("../lexicons/tools/umbrae/private/getTimeline.json"),
    ),
    (
        PRIVATE_GET_POST_THREAD,
        include_str!("../lexicons/tools/umbrae/private/getPostThread.json"),
    ),
];

/// A lexicon document by NSID.
pub fn get(nsid: &str) -> Option<&'static str> {
    LEXICONS.iter().find(|(n, _)| *n == nsid).map(|(_, d)| *d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn documents_parse_and_carry_their_ids() {
        for (nsid, doc) in LEXICONS {
            let v: Value = serde_json::from_str(doc).unwrap();
            assert_eq!(v["lexicon"], 1, "{nsid}");
            assert_eq!(v["id"], *nsid);
            // A defs document holds only named definitions.
            assert_eq!(
                v["defs"]["main"].is_object(),
                !nsid.ends_with(".defs"),
                "{nsid}"
            );
        }
        let defs: Value = serde_json::from_str(get(COMMUNITY_DEFS).unwrap()).unwrap();
        assert!(defs["defs"]["communityRef"].is_object());
        let (doc, name) = UNAVAILABLE_POST.split_once('#').unwrap();
        assert_eq!(doc, COMMUNITY_DEFS);
        assert!(defs["defs"][name].is_object());
        assert!(get(POST).is_some());
        assert!(get("tools.umbrae.nope").is_none());
    }

    #[test]
    fn hidden_block_notices() {
        // The block notice: a string URI (not an at-uri), blocked a const
        // true, and the author with which way the block runs.
        let defs: Value = serde_json::from_str(get(COMMUNITY_DEFS).unwrap()).unwrap();
        let (doc, name) = BLOCKED_POST.split_once('#').unwrap();
        assert_eq!(doc, COMMUNITY_DEFS);
        let bp = &defs["defs"][name];
        assert_eq!(
            bp["required"],
            serde_json::json!(["uri", "blocked", "author"])
        );
        assert_eq!(bp["properties"]["uri"]["type"], "string");
        assert!(bp["properties"]["uri"]["format"].is_null());
        assert_eq!(bp["properties"]["blocked"]["const"], true);
        assert_eq!(bp["properties"]["author"]["ref"], "#blockedAuthor");
        let author = &defs["defs"]["blockedAuthor"];
        assert_eq!(author["required"], serde_json::json!(["did"]));
        for k in ["blockedBy", "blocking"] {
            assert_eq!(
                author["properties"]["viewer"]["properties"][k]["type"],
                "boolean"
            );
        }

        // getRelationships: 1 to 25 DIDs in, one relationship each out.
        let rel: Value = serde_json::from_str(get(ACTOR_GET_RELATIONSHIPS).unwrap()).unwrap();
        let main = &rel["defs"]["main"];
        assert_eq!(main["type"], "query");
        let actors = &main["parameters"]["properties"]["actors"];
        assert_eq!(
            (&actors["minLength"], &actors["maxLength"]),
            (&1.into(), &25.into())
        );
        assert_eq!(actors["items"]["format"], "did");
        assert_eq!(
            main["output"]["schema"]["properties"]["relationships"]["items"]["ref"],
            "#relationship"
        );
        let r = &rel["defs"]["relationship"];
        assert_eq!(
            r["required"],
            serde_json::json!(["did", "blockedBy", "blocking"])
        );

        // getAccess and unfollow know blocked; requestFollow refuses with
        // BlockedByActor; the read surface carries the notice.
        for nsid in [PRIVATE_GET_ACCESS, PRIVATE_UNFOLLOW] {
            let v: Value = serde_json::from_str(get(nsid).unwrap()).unwrap();
            let known =
                &v["defs"]["main"]["output"]["schema"]["properties"]["state"]["knownValues"];
            assert_eq!(
                known,
                &serde_json::json!(["owner", "allowed", "requested", "blocked", "none"]),
                "{nsid}"
            );
        }
        let errors = |nsid: &str| -> Vec<String> {
            let v: Value = serde_json::from_str(get(nsid).unwrap()).unwrap();
            v["defs"]["main"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            errors(PRIVATE_REQUEST_FOLLOW),
            [
                "AccountNotFound",
                "NotAllowed",
                "BlockedByActor",
                NOT_ADMITTED
            ]
        );
        assert_eq!(
            errors(PRIVATE_LIST_RECORDS),
            [
                "AccountNotFound",
                "BlockedActor",
                "BlockedByActor",
                NOT_ADMITTED
            ]
        );
        let records: Value = serde_json::from_str(get(PRIVATE_GET_RECORDS).unwrap()).unwrap();
        assert_eq!(
            records["defs"]["main"]["output"]["schema"]["properties"]["records"]["items"]["refs"],
            serde_json::json!(["#record", "#notFound", BLOCKED_POST])
        );
        let inter: Value = serde_json::from_str(get(PRIVATE_LIST_INTERACTIONS).unwrap()).unwrap();
        let out = &inter["defs"]["main"]["output"]["schema"];
        assert_eq!(out["properties"]["blocked"]["items"]["ref"], BLOCKED_POST);
        assert_eq!(out["required"], serde_json::json!(["records"]));
    }

    #[test]
    fn space_type_declares_its_collections() {
        let v: Value = serde_json::from_str(get(SPACE_TYPE).unwrap()).unwrap();
        let main = &v["defs"]["main"];
        assert_eq!(main["type"], "space");
        assert_eq!(main["key"], "any");
        let cols: Vec<_> = main["collections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(
            cols,
            [
                POST,
                LIKE,
                GROUP,
                BOOKMARK,
                REPOST,
                LIST,
                LISTITEM,
                EXEMPTION,
                PROFILE,
                FOLLOW,
                THREADGATE,
                POSTGATE,
                FEED,
                LIST_SUBSCRIPTION,
                SPACE_LABEL,
                BSKY_BLOCK,
                BSKY_STATUS,
                BSKY_VERIFICATION,
                FEED_GENERATOR,
                STARTERPACK,
                LIST_OPT_OUT,
                NOTIFICATION_PREFS
            ]
        );
        assert!(get(FEED_GET_SKELETON).is_some());
    }

    #[test]
    fn notification_prefs_shape() {
        let v: Value = serde_json::from_str(get(NOTIFICATION_PREFS).unwrap()).unwrap();
        let main = &v["defs"]["main"];
        assert_eq!(main["type"], "record");
        assert_eq!(main["key"], "literal:self");
        let rec = &main["record"];
        assert_eq!(rec["required"], serde_json::json!(["createdAt"]));
        let p = &rec["properties"];
        assert_eq!(p["newPosts"]["type"], "string");
        assert_eq!(
            p["newPosts"]["knownValues"],
            serde_json::json!([NEW_POSTS_OFF, NEW_POSTS_GROUPS, NEW_POSTS_ALL])
        );
        assert_eq!(p["newPosts"]["maxLength"], 64);
        assert!(p["newPosts"]["enum"].is_null());
        for k in ["createdAt", "updatedAt"] {
            assert_eq!(p[k]["format"], "datetime", "{k}");
        }
        assert_eq!(p.as_object().unwrap().len(), 3);
    }

    #[test]
    fn labeler_space_type_declares_its_collections() {
        let v: Value = serde_json::from_str(get(LABELER_SPACE_TYPE).unwrap()).unwrap();
        let main = &v["defs"]["main"];
        assert_eq!(main["type"], "space");
        assert_eq!(main["key"], "literal:self");
        let cols: Vec<_> = main["collections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(
            cols,
            [
                LABEL,
                LABELER_PROFILE,
                LABELER_POLICIES,
                LABELER_REASONS,
                LABELER_AUDIENCE
            ]
        );
    }

    #[test]
    fn private_space_type_declares_its_collections() {
        let v: Value = serde_json::from_str(get(PRIVATE_SPACE_TYPE).unwrap()).unwrap();
        let main = &v["defs"]["main"];
        assert_eq!(main["type"], "space");
        assert_eq!(main["key"], "literal:self");
        let cols: Vec<_> = main["collections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        let mut want = PRIVATE_COLLECTIONS.to_vec();
        want.push(PRIVATE_APPROVAL);
        want.push(SPACE_LABEL);
        assert_eq!(cols, want);
        // The approval is a TID-keyed record naming a DID, and the rules
        // carry the approvalsInSpace flag.
        let approval: Value = serde_json::from_str(get(PRIVATE_APPROVAL).unwrap()).unwrap();
        let am = &approval["defs"]["main"];
        assert_eq!(am["key"], "tid");
        assert_eq!(am["record"]["properties"]["subject"]["format"], "did");
        assert_eq!(
            am["record"]["required"],
            serde_json::json!(["subject", "createdAt"])
        );
        // The rule types and the private audience are defined where their
        // NSIDs say.
        let rules: Value = serde_json::from_str(get(PRIVATE_RULES).unwrap()).unwrap();
        assert_eq!(
            rules["defs"]["main"]["record"]["properties"]["approvalsInSpace"]["type"],
            "boolean"
        );
        for ty in [
            PRIVATE_RULE_APPROVED_FOLLOWERS,
            PRIVATE_RULE_FOLLOWING,
            PRIVATE_RULE_MUTUALS,
            PRIVATE_RULE_LIST,
        ] {
            let (doc, name) = ty.split_once('#').unwrap();
            assert_eq!(doc, PRIVATE_RULES);
            assert!(rules["defs"][name].is_object(), "{ty}");
            assert!(
                rules["defs"]["main"]["record"]["properties"]["allow"]["items"]["refs"]
                    .as_array()
                    .unwrap()
                    .contains(&Value::from(format!("#{name}")))
            );
        }
        let profile: Value = serde_json::from_str(get(PROFILE).unwrap()).unwrap();
        let (_, name) = AUDIENCE_PRIVATE.split_once('#').unwrap();
        assert!(profile["defs"][name].is_object());
        // Every record and method is listed, and the shared record def that
        // listRecords and listInteractions refer to exists.
        for nsid in [
            PRIVATE_DECLARATION,
            PRIVATE_REGISTER,
            PRIVATE_UNREGISTER,
            PRIVATE_MOVE,
            PRIVATE_REQUEST_FOLLOW,
            PRIVATE_WITHDRAW_REQUEST,
            PRIVATE_UNFOLLOW,
            PRIVATE_LIST_REQUESTS,
            PRIVATE_GET_ACCESS,
            PRIVATE_LIST_RECORDS,
            PRIVATE_GET_RECORDS,
            PRIVATE_LIST_INTERACTIONS,
            PRIVATE_GET_BLOB,
        ] {
            assert!(get(nsid).is_some(), "{nsid}");
        }
        // A native move reports each batch: what it moved, what it refused,
        // and whether anything is left.
        let mv: Value = serde_json::from_str(get(PRIVATE_MOVE).unwrap()).unwrap();
        let out = &mv["defs"]["main"]["output"]["schema"];
        assert_eq!(out["properties"]["moved"]["type"], "integer");
        assert_eq!(out["properties"]["done"]["type"], "boolean");
        assert_eq!(out["properties"]["refused"]["items"]["format"], "at-uri");
        assert_eq!(out["required"], serde_json::json!([]));
        // Unfollowing: the method, `following` beside every state answer,
        // and departures naming approval keys.
        let unfollow: Value = serde_json::from_str(get(PRIVATE_UNFOLLOW).unwrap()).unwrap();
        assert_eq!(unfollow["defs"]["main"]["type"], "procedure");
        for nsid in [PRIVATE_UNFOLLOW, PRIVATE_REQUEST_FOLLOW] {
            let v: Value = serde_json::from_str(get(nsid).unwrap()).unwrap();
            let out = &v["defs"]["main"]["output"]["schema"];
            assert_eq!(out["properties"]["following"]["type"], "boolean", "{nsid}");
            assert_eq!(out["required"], serde_json::json!(["state"]), "{nsid}");
        }
        let access: Value = serde_json::from_str(get(PRIVATE_GET_ACCESS).unwrap()).unwrap();
        let out = &access["defs"]["main"]["output"]["schema"];
        assert_eq!(out["properties"]["following"]["type"], "boolean");
        assert_eq!(out["required"], serde_json::json!(["state"]));
        let requests: Value = serde_json::from_str(get(PRIVATE_LIST_REQUESTS).unwrap()).unwrap();
        let out = &requests["defs"]["main"]["output"]["schema"];
        assert_eq!(out["required"], serde_json::json!(["requests"]));
        assert_eq!(
            out["properties"]["departures"]["items"]["ref"],
            "#departure"
        );
        let d = &requests["defs"]["departure"];
        assert_eq!(
            d["properties"]["approvals"]["items"]["format"],
            "record-key"
        );
        assert_eq!(d["required"], serde_json::json!(["did", "approvals"]));
        let records: Value = serde_json::from_str(get(PRIVATE_GET_RECORDS).unwrap()).unwrap();
        assert!(records["defs"]["record"].is_object());
        assert!(records["defs"]["notFound"].is_object());
    }

    #[test]
    fn timeline_and_admitting_shapes() {
        let doc = |nsid: &str| -> Value { serde_json::from_str(get(nsid).unwrap()).unwrap() };
        // getAdmitting: 1 to 100 DIDs in, the admitting DIDs out.
        let adm = doc(PRIVATE_GET_ADMITTING);
        let main = &adm["defs"]["main"];
        assert_eq!(main["type"], "query");
        assert_eq!(
            main["parameters"]["required"],
            serde_json::json!(["actors"])
        );
        let actors = &main["parameters"]["properties"]["actors"];
        assert_eq!(
            (&actors["minLength"], &actors["maxLength"]),
            (&1.into(), &100.into())
        );
        assert_eq!(actors["items"]["format"], "did");
        let out = &main["output"]["schema"];
        assert_eq!(out["required"], serde_json::json!(["admitting"]));
        assert_eq!(out["properties"]["admitting"]["items"]["format"], "did");
        assert_eq!(main["errors"][0]["name"], NOT_ADMITTED);

        // getTimeline: limit 1 to 100, default 50, and a cursor; items of
        // {record, sortAt}, with the shared record def.
        let tl = doc(PRIVATE_GET_TIMELINE);
        let main = &tl["defs"]["main"];
        assert_eq!(main["type"], "query");
        let params = &main["parameters"];
        assert!(params["required"].is_null());
        let limit = &params["properties"]["limit"];
        assert_eq!(limit["type"], "integer");
        assert_eq!(
            (&limit["minimum"], &limit["maximum"], &limit["default"]),
            (&1.into(), &100.into(), &50.into())
        );
        assert_eq!(params["properties"]["cursor"]["type"], "string");
        let out = &main["output"]["schema"];
        assert_eq!(out["required"], serde_json::json!(["items"]));
        assert_eq!(out["properties"]["items"]["items"]["ref"], "#item");
        assert_eq!(out["properties"]["cursor"]["type"], "string");
        let item = &tl["defs"]["item"];
        assert_eq!(item["required"], serde_json::json!(["record", "sortAt"]));
        assert_eq!(
            item["properties"]["record"]["ref"],
            format!("{PRIVATE_GET_RECORDS}#record")
        );
        assert_eq!(item["properties"]["sortAt"]["format"], "datetime");
    }

    #[test]
    fn notification_shapes() {
        let doc = |nsid: &str| -> Value { serde_json::from_str(get(nsid).unwrap()).unwrap() };
        // listNotifications: limit 1 to 100, default 50, a cursor and
        // reasons; {notifications, cursor?, seenAt?}.
        let ln = doc(NOTIFICATION_LIST);
        let main = &ln["defs"]["main"];
        assert_eq!(main["type"], "query");
        let params = &main["parameters"];
        assert!(params["required"].is_null());
        let limit = &params["properties"]["limit"];
        assert_eq!(
            (&limit["minimum"], &limit["maximum"], &limit["default"]),
            (&1.into(), &100.into(), &50.into())
        );
        assert_eq!(params["properties"]["cursor"]["type"], "string");
        let reasons = &params["properties"]["reasons"];
        assert_eq!(
            (&reasons["type"], &reasons["items"]["type"]),
            (&"array".into(), &"string".into())
        );
        let out = &main["output"]["schema"];
        assert_eq!(out["required"], serde_json::json!(["notifications"]));
        assert_eq!(
            out["properties"]["notifications"]["items"]["ref"],
            "#notification"
        );
        assert_eq!(out["properties"]["cursor"]["type"], "string");
        assert_eq!(out["properties"]["seenAt"]["format"], "datetime");
        // #notification: uri, cid and record are optional, since the row
        // reasons omit them; author too, since invite and join-approved
        // never name a moderator.
        let n = &ln["defs"]["notification"];
        assert_eq!(
            n["required"],
            serde_json::json!(["reason", "isRead", "indexedAt"])
        );
        let p = &n["properties"];
        for k in [
            "uri",
            "cid",
            "author",
            "reason",
            "reasonSubject",
            "record",
            "community",
            "isRead",
            "indexedAt",
        ] {
            assert!(p[k].is_object(), "{k}");
        }
        assert_eq!(p["author"]["ref"], "#author");
        assert_eq!(
            p["community"]["ref"],
            format!("{COMMUNITY_DEFS}#communityRef")
        );
        assert_eq!(p["record"]["type"], "unknown");
        assert_eq!(p["isRead"]["type"], "boolean");
        assert_eq!(p["indexedAt"]["format"], "datetime");
        assert_eq!(
            p["reason"]["knownValues"],
            serde_json::json!([
                "like",
                "repost",
                "reply",
                "quote",
                "mention",
                "subscribed-post",
                "follow-request",
                "follow-approved",
                "join-request",
                "invite",
                "join-approved"
            ])
        );
        let author = &ln["defs"]["author"];
        assert_eq!(author["required"], serde_json::json!(["did"]));
        assert_eq!(author["properties"]["did"]["format"], "did");

        // getUnreadCount: no params, {count}, capped at 1000.
        let uc = doc(NOTIFICATION_GET_UNREAD_COUNT);
        let main = &uc["defs"]["main"];
        assert_eq!(main["type"], "query");
        assert!(main["parameters"].is_null());
        assert_eq!(
            main["output"]["schema"]["required"],
            serde_json::json!(["count"])
        );
        let count = &main["output"]["schema"]["properties"]["count"];
        assert_eq!(count["type"], "integer");
        assert_eq!(count["maximum"], 1000);

        // updateSeen: {seenAt: datetime} → {}.
        let us = doc(NOTIFICATION_UPDATE_SEEN);
        let main = &us["defs"]["main"];
        assert_eq!(main["type"], "procedure");
        let input = &main["input"]["schema"];
        assert_eq!(input["required"], serde_json::json!(["seenAt"]));
        assert_eq!(input["properties"]["seenAt"]["format"], "datetime");
        let out = &main["output"]["schema"];
        assert_eq!(out["properties"], serde_json::json!({}));

        // putPreferences: {newPosts} → {callAgainBy}, with the record's
        // known values.
        let pp = doc(NOTIFICATION_PUT_PREFERENCES);
        let main = &pp["defs"]["main"];
        assert_eq!(main["type"], "procedure");
        let input = &main["input"]["schema"];
        assert_eq!(input["required"], serde_json::json!(["newPosts"]));
        assert_eq!(
            input["properties"]["newPosts"]["knownValues"],
            serde_json::json!([NEW_POSTS_OFF, NEW_POSTS_GROUPS, NEW_POSTS_ALL])
        );
        let out = &main["output"]["schema"];
        assert_eq!(out["required"], serde_json::json!(["callAgainBy"]));
        assert_eq!(out["properties"]["callAgainBy"]["format"], "datetime");
    }

    /// The removed methods' documents, as published from `lexicons/removed/`.
    const REMOVED: &[(&str, &str)] = &[
        (
            "tools.umbrae.community.registerProfile",
            include_str!("../lexicons/removed/tools/umbrae/community/registerProfile.json"),
        ),
        (
            "tools.umbrae.community.registerBlocks",
            include_str!("../lexicons/removed/tools/umbrae/community/registerBlocks.json"),
        ),
        (
            "tools.umbrae.private.listNotifications",
            include_str!("../lexicons/removed/tools/umbrae/private/listNotifications.json"),
        ),
        (
            "tools.umbrae.private.getUnreadCount",
            include_str!("../lexicons/removed/tools/umbrae/private/getUnreadCount.json"),
        ),
        (
            "tools.umbrae.private.updateSeen",
            include_str!("../lexicons/removed/tools/umbrae/private/updateSeen.json"),
        ),
    ];

    #[test]
    fn removed_methods_are_tombstones_only() {
        for (nsid, d) in REMOVED {
            // Not in the build's set.
            assert!(get(nsid).is_none(), "{nsid}");
            // Still a well-formed document under its NSID, saying it's
            // removed and naming what replaces it.
            let v: Value = serde_json::from_str(d).unwrap();
            assert_eq!(v["id"], *nsid);
            let desc = v["defs"]["main"]["description"].as_str().unwrap();
            assert!(desc.starts_with("Removed in Umbrae 0.11.0"), "{nsid}");
            let replacement = if nsid.starts_with("tools.umbrae.community.") {
                SPACE_PUT_DELEGATIONS
            } else {
                "tools.umbrae.notification."
            };
            assert!(desc.contains(replacement), "{nsid}");
        }
    }

    fn doc(nsid: &str) -> Value {
        serde_json::from_str(get(nsid).unwrap_or_else(|| panic!("{nsid} is listed"))).unwrap()
    }

    /// Every method an app serves, by family.
    const APP_METHODS: &[&str] = &[
        COMMUNITY_GET,
        COMMUNITY_JOIN,
        COMMUNITY_LEAVE,
        COMMUNITY_LIST_MEMBERS,
        COMMUNITY_DECIDE,
        COMMUNITY_INVITE,
        COMMUNITY_REMOVE,
        COMMUNITY_CANCEL_INVITATION,
        COMMUNITY_LIST_MINE,
        COMMUNITY_REGISTER_SPACE,
        COMMUNITY_GET_TIMELINE,
        COMMUNITY_GET_FEED_POSTS,
        COMMUNITY_GET_POST_THREAD,
        COMMUNITY_LIST_INTERACTIONS,
        COMMUNITY_LIST_RECORDS,
        COMMUNITY_GET_RECORDS,
        COMMUNITY_GET_BLOB,
        SPACE_PUT_DELEGATIONS,
        SPACE_GET_TIMELINE,
        SPACE_GET_POST_THREAD,
        SPACE_LIST_INTERACTIONS,
        SPACE_LIST_RECORDS,
        SPACE_GET_RECORDS,
        SPACE_GET_BLOB,
        SPACE_LIST_SPACES,
        NOTIFICATION_LIST,
        NOTIFICATION_GET_UNREAD_COUNT,
        NOTIFICATION_UPDATE_SEEN,
        NOTIFICATION_PUT_PREFERENCES,
        ACTOR_GET_PROFILE,
        ACTOR_GET_PROFILES,
        ACTOR_GET_PROFILE_BLOB,
        ACTOR_GET_RELATIONSHIPS,
        FEED_GET_SKELETON,
        PRIVATE_REGISTER,
        PRIVATE_UNREGISTER,
        PRIVATE_REQUEST_FOLLOW,
        PRIVATE_WITHDRAW_REQUEST,
        PRIVATE_UNFOLLOW,
        PRIVATE_LIST_REQUESTS,
        PRIVATE_GET_ACCESS,
        PRIVATE_LIST_RECORDS,
        PRIVATE_GET_RECORDS,
        PRIVATE_LIST_INTERACTIONS,
        PRIVATE_GET_BLOB,
        PRIVATE_GET_ADMITTING,
        PRIVATE_GET_TIMELINE,
        PRIVATE_GET_POST_THREAD,
    ];

    #[test]
    fn every_app_method_may_answer_not_admitted() {
        for nsid in APP_METHODS {
            let v = doc(nsid);
            let errors = v["defs"]["main"]["errors"].as_array().unwrap();
            assert!(errors.iter().any(|e| e["name"] == NOT_ADMITTED), "{nsid}");
        }
        // Every method in the documents is either an app's or the PDS's
        // native move.
        for (nsid, d) in LEXICONS {
            let v: Value = serde_json::from_str(d).unwrap();
            let ty = v["defs"]["main"]["type"].as_str().unwrap_or_default();
            if ty == "query" || ty == "procedure" {
                assert!(
                    APP_METHODS.contains(nsid) || *nsid == PRIVATE_MOVE,
                    "{nsid}"
                );
            }
        }
        assert!(doc(PRIVATE_MOVE)["defs"]["main"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["name"] != NOT_ADMITTED));
    }

    /// Every `ref` and union member of a document resolves to a definition
    /// in these documents, or in the upstream ones they name.
    #[test]
    fn view_references_resolve() {
        fn refs(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    if m.get("type").and_then(Value::as_str) == Some("ref") {
                        out.push(m["ref"].as_str().unwrap().to_owned());
                    }
                    if m.get("type").and_then(Value::as_str) == Some("union") {
                        for r in m["refs"].as_array().unwrap() {
                            out.push(r.as_str().unwrap().to_owned());
                        }
                    }
                    m.values().for_each(|x| refs(x, out));
                }
                Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
                _ => {}
            }
        }
        for nsid in [
            COMMUNITY_DEFS,
            COMMUNITY_GET_TIMELINE,
            COMMUNITY_GET_FEED_POSTS,
            COMMUNITY_GET_POST_THREAD,
            COMMUNITY_LIST_INTERACTIONS,
            COMMUNITY_LIST_RECORDS,
            COMMUNITY_GET_RECORDS,
            COMMUNITY_GET_BLOB,
            SPACE_PUT_DELEGATIONS,
            SPACE_DEFS,
            SPACE_GET_TIMELINE,
            SPACE_GET_POST_THREAD,
            SPACE_LIST_INTERACTIONS,
            SPACE_LIST_RECORDS,
            SPACE_GET_RECORDS,
            SPACE_GET_BLOB,
            SPACE_LIST_SPACES,
            NOTIFICATION_LIST,
            NOTIFICATION_GET_UNREAD_COUNT,
            NOTIFICATION_UPDATE_SEEN,
            NOTIFICATION_PUT_PREFERENCES,
            ACTOR_GET_PROFILES,
            PRIVATE_GET_POST_THREAD,
            PRIVATE_GET_RECORDS,
            PRIVATE_GET_TIMELINE,
        ] {
            let mut out = Vec::new();
            refs(&doc(nsid), &mut out);
            for r in out {
                let (d, name) = match r.split_once('#') {
                    Some(("", n)) => (nsid.to_owned(), n.to_owned()),
                    Some((d, n)) => (d.to_owned(), n.to_owned()),
                    None => (r.clone(), "main".to_owned()),
                };
                // The one upstream definition the views use.
                if d == "com.atproto.label.defs" {
                    assert_eq!(name, "label", "{nsid}: {r}");
                    continue;
                }
                assert!(doc(&d)["defs"][&name].is_object(), "{nsid}: {r}");
            }
        }
        // The `$type` constants name real definitions.
        for ty in [
            POST_VIEW,
            EMBEDDED_POST,
            REPLY_CONTEXT,
            DETACHED_POST,
            FEED_ITEM,
            REASON_REPOST,
            THREAD_NODE,
            RECORD_VIEW,
            NOT_FOUND_VIEW,
            SPACE_POST_VIEW,
            SPACE_FEED_ITEM,
            SPACE_THREAD_NODE,
            SPACE_VIEW,
            REPLY_GATE,
            PRIVATE_THREAD_NODE,
            PRIVATE_THREAD_POST,
            PRIVATE_PUBLIC_POST,
        ] {
            let (d, name) = ty.split_once('#').unwrap();
            assert!(doc(d)["defs"][name].is_object(), "{ty}");
        }
    }

    #[test]
    fn community_reading_shapes() {
        let params = |nsid: &str| doc(nsid)["defs"]["main"]["parameters"].clone();
        // Every list: limit 1 to 100, default 50, and a cursor in and out.
        for nsid in [
            COMMUNITY_GET_TIMELINE,
            COMMUNITY_GET_FEED_POSTS,
            COMMUNITY_LIST_INTERACTIONS,
            COMMUNITY_LIST_RECORDS,
            PRIVATE_LIST_RECORDS,
            PRIVATE_LIST_INTERACTIONS,
        ] {
            let p = params(nsid);
            let limit = &p["properties"]["limit"];
            assert_eq!(
                (&limit["minimum"], &limit["maximum"], &limit["default"]),
                (&1.into(), &100.into(), &50.into()),
                "{nsid}"
            );
            assert_eq!(p["properties"]["cursor"]["type"], "string", "{nsid}");
            let out = &doc(nsid)["defs"]["main"]["output"]["schema"];
            assert_eq!(out["properties"]["cursor"]["type"], "string", "{nsid}");
        }
        assert!(params(COMMUNITY_GET_TIMELINE)["required"].is_null());
        assert_eq!(
            params(COMMUNITY_LIST_RECORDS)["required"],
            serde_json::json!(["key", "collection"])
        );
        let t = params(COMMUNITY_GET_POST_THREAD);
        assert_eq!(t["required"], serde_json::json!(["uri"]));
        let (depth, height) = (&t["properties"]["depth"], &t["properties"]["parentHeight"]);
        assert_eq!(
            (&depth["minimum"], &depth["maximum"], &depth["default"]),
            (&0.into(), &10.into(), &6.into())
        );
        assert_eq!(
            (&height["minimum"], &height["maximum"], &height["default"]),
            (&0.into(), &100.into(), &80.into())
        );
        let uris = &params(COMMUNITY_GET_RECORDS)["properties"]["uris"];
        assert_eq!(uris["maxLength"], 25);
        assert_eq!(
            doc(COMMUNITY_GET_RECORDS)["defs"]["main"]["output"]["schema"]["properties"]["records"]
                ["items"]["refs"],
            serde_json::json!([POST_VIEW, RECORD_VIEW, NOT_FOUND_VIEW, BLOCKED_POST])
        );
        assert_eq!(
            doc(COMMUNITY_GET_BLOB)["defs"]["main"]["output"]["encoding"],
            "*/*"
        );

        // The views.
        let defs = doc(COMMUNITY_DEFS);
        let d = &defs["defs"];
        assert_eq!(
            d["postView"]["required"],
            serde_json::json!([
                "record",
                "sortAt",
                "community",
                "replyCount",
                "likeCount",
                "repostCount",
                "quoteCount"
            ])
        );
        assert_eq!(
            d["postView"]["properties"]["quote"]["refs"],
            serde_json::json!([
                "#embeddedPost",
                "#unavailablePost",
                "#blockedPost",
                "#detachedPost"
            ])
        );
        for k in ["root", "parent"] {
            assert_eq!(
                d["replyContext"]["properties"][k]["refs"],
                serde_json::json!(["#embeddedPost", "#unavailablePost", "#blockedPost"])
            );
        }
        // A placeholder carries no URI; a detached quote does.
        assert_eq!(d["unavailablePost"]["properties"], serde_json::json!({}));
        assert_eq!(d["detachedPost"]["properties"]["detached"]["const"], true);
        assert_eq!(
            d["threadNode"]["properties"]["post"]["refs"],
            serde_json::json!(["#postView", "#unavailablePost", "#blockedPost"])
        );
        assert_eq!(d["threadNode"]["required"], serde_json::json!(["post"]));
        assert_eq!(d["item"]["required"], serde_json::json!(["post", "sortAt"]));
        assert_eq!(
            d["reasonRepost"]["properties"]["record"]["ref"],
            RECORD_VIEW
        );
        // No bookmark state: bookmarks sit in only-me.
        assert!(d["postViewerState"]["properties"]["bookmarked"].is_null());
    }

    #[test]
    fn the_handoff_shape() {
        let v = doc(SPACE_PUT_DELEGATIONS);
        let main = &v["defs"]["main"];
        assert_eq!(main["type"], "procedure");
        let input = &main["input"]["schema"];
        assert_eq!(input["required"], serde_json::json!(["delegations"]));
        assert_eq!(input["properties"]["delegations"]["maxLength"], 25);
        assert!(input["properties"]["delegations"]["minLength"].is_null());
        let entry = &v["defs"]["entry"];
        assert_eq!(entry["required"], serde_json::json!(["space"]));
        assert_eq!(entry["properties"]["withdraw"]["type"], "boolean");
        let out = &main["output"]["schema"];
        assert_eq!(
            out["required"],
            serde_json::json!(["results", "wanted", "callAgainBy"])
        );
        assert_eq!(out["properties"]["wanted"]["maxLength"], 25);
        assert_eq!(out["properties"]["callAgainBy"]["format"], "datetime");
        assert_eq!(out["properties"]["appClientId"]["format"], "uri");
        let known: Vec<&str> = v["defs"]["result"]["properties"]["status"]["knownValues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        let ours: Vec<&str> = DelegationStatus::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(known, ours);
        for s in DelegationStatus::ALL {
            assert_eq!(DelegationStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(DelegationStatus::parse("OK"), None);
        // The profile and block space name the handoff, not the removed
        // community methods.
        for nsid in [PROFILE, SPACE_TYPE] {
            let d = get(nsid).unwrap();
            assert!(d.contains(SPACE_PUT_DELEGATIONS), "{nsid}");
            assert!(!d.contains("registerProfile"), "{nsid}");
            assert!(!d.contains("registerBlocks"), "{nsid}");
        }
    }

    #[test]
    fn space_reading_shapes() {
        let params = |nsid: &str| doc(nsid)["defs"]["main"]["parameters"].clone();
        let errors = |nsid: &str| -> Vec<String> {
            doc(nsid)["defs"]["main"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_owned())
                .collect()
        };
        // Every list: limit 1 to 100, default 50, and a cursor in and out.
        for nsid in [
            SPACE_GET_TIMELINE,
            SPACE_LIST_INTERACTIONS,
            SPACE_LIST_RECORDS,
            SPACE_LIST_SPACES,
            NOTIFICATION_LIST,
        ] {
            let p = params(nsid);
            let limit = &p["properties"]["limit"];
            assert_eq!(
                (&limit["minimum"], &limit["maximum"], &limit["default"]),
                (&1.into(), &100.into(), &50.into()),
                "{nsid}"
            );
            assert_eq!(p["properties"]["cursor"]["type"], "string", "{nsid}");
            let out = &doc(nsid)["defs"]["main"]["output"]["schema"];
            assert_eq!(out["properties"]["cursor"]["type"], "string", "{nsid}");
        }
        assert!(params(SPACE_GET_TIMELINE)["required"].is_null());
        assert_eq!(
            params(SPACE_LIST_RECORDS)["required"],
            serde_json::json!(["space", "collection"])
        );
        assert_eq!(
            params(SPACE_LIST_INTERACTIONS)["required"],
            serde_json::json!(["subject"])
        );
        for nsid in [SPACE_GET_POST_THREAD, PRIVATE_GET_POST_THREAD] {
            let t = params(nsid);
            assert_eq!(t["required"], serde_json::json!(["uri"]), "{nsid}");
            let (depth, height) = (&t["properties"]["depth"], &t["properties"]["parentHeight"]);
            assert_eq!(
                (&depth["minimum"], &depth["maximum"], &depth["default"]),
                (&0.into(), &10.into(), &6.into())
            );
            assert_eq!(
                (&height["minimum"], &height["maximum"], &height["default"]),
                (&0.into(), &100.into(), &80.into())
            );
            assert_eq!(errors(nsid), ["RecordNotFound", NOT_ADMITTED], "{nsid}");
        }
        assert_eq!(
            params(SPACE_GET_RECORDS)["properties"]["uris"]["maxLength"],
            25
        );
        assert_eq!(
            doc(SPACE_GET_RECORDS)["defs"]["main"]["output"]["schema"]["properties"]["records"]
                ["items"]["refs"],
            serde_json::json!([SPACE_POST_VIEW, RECORD_VIEW, NOT_FOUND_VIEW, BLOCKED_POST])
        );
        assert_eq!(
            doc(SPACE_GET_BLOB)["defs"]["main"]["output"]["encoding"],
            "*/*"
        );
        for nsid in [SPACE_GET_TIMELINE, SPACE_LIST_RECORDS] {
            assert_eq!(errors(nsid), ["SpaceNotFound", NOT_ADMITTED], "{nsid}");
        }
        assert_eq!(errors(SPACE_GET_BLOB), ["BlobNotFound", NOT_ADMITTED]);

        // The views: AA's community shapes with space in place of community,
        // and no feeds.
        let defs = doc(SPACE_DEFS);
        let d = &defs["defs"];
        assert_eq!(
            d["postView"]["required"],
            serde_json::json!([
                "record",
                "sortAt",
                "space",
                "replyCount",
                "likeCount",
                "repostCount",
                "quoteCount"
            ])
        );
        let pv = &d["postView"]["properties"];
        assert!(pv["community"].is_null());
        assert!(pv["feeds"].is_null());
        assert_eq!(pv["reply"]["ref"], REPLY_CONTEXT);
        assert_eq!(
            pv["quote"]["refs"],
            serde_json::json!([EMBEDDED_POST, UNAVAILABLE_POST, BLOCKED_POST, DETACHED_POST])
        );
        assert_eq!(pv["replyGate"]["ref"], "#replyGate");
        assert_eq!(
            d["threadNode"]["properties"]["post"]["refs"],
            serde_json::json!(["#postView", UNAVAILABLE_POST, BLOCKED_POST])
        );
        assert_eq!(d["item"]["properties"]["reason"]["ref"], REASON_REPOST);
        // A space view carries no member list.
        let sv = &d["spaceView"];
        assert_eq!(
            sv["required"],
            serde_json::json!(["space", "kind", "authority", "viewer"])
        );
        assert_eq!(
            sv["properties"]["kind"]["knownValues"],
            serde_json::json!(["group", "followers", "onlyMe", "everyone"])
        );
        assert!(sv["properties"]["members"].is_null());
        // replyGate: kinds only, never a list or the gate's URI.
        let (doc_id, name) = REPLY_GATE.split_once('#').unwrap();
        assert_eq!(doc_id, SPACE_DEFS);
        let rg = &d[name];
        assert_eq!(rg["required"], serde_json::json!(["allow"]));
        assert_eq!(
            rg["properties"]["allow"]["items"]["knownValues"],
            serde_json::json!(["mention", "following", "follower", "list"])
        );
        assert_eq!(rg["properties"].as_object().unwrap().len(), 1);
        // Community post views carry it too.
        assert_eq!(
            doc(COMMUNITY_DEFS)["defs"]["postView"]["properties"]["replyGate"]["ref"],
            REPLY_GATE
        );
    }

    #[test]
    fn private_thread_and_batch_profile_shapes() {
        let t = doc(PRIVATE_GET_POST_THREAD);
        let d = &t["defs"];
        assert_eq!(
            d["threadNode"]["properties"]["post"]["refs"],
            serde_json::json!(["#threadPost", UNAVAILABLE_POST, BLOCKED_POST, "#publicPost"])
        );
        assert_eq!(
            d["threadPost"]["required"],
            serde_json::json!(["record", "sortAt"])
        );
        assert_eq!(d["threadPost"]["properties"]["record"]["ref"], RECORD_VIEW);
        assert_eq!(d["publicPost"]["required"], serde_json::json!(["uri"]));
        assert_eq!(d["publicPost"]["properties"]["uri"]["format"], "at-uri");
        // No reply gate on the private surface: gates are the client's.
        assert!(!get(PRIVATE_GET_POST_THREAD).unwrap().contains(REPLY_GATE));

        let p = doc(ACTOR_GET_PROFILES);
        let main = &p["defs"]["main"];
        assert_eq!(main["type"], "query");
        let actors = &main["parameters"]["properties"]["actors"];
        assert_eq!(
            (&actors["minLength"], &actors["maxLength"]),
            (&1.into(), &25.into())
        );
        assert_eq!(actors["items"]["format"], "did");
        assert_eq!(
            main["output"]["schema"]["properties"]["profiles"]["items"]["refs"],
            serde_json::json!(["#profileView", "#notFound"])
        );
        // The view is getProfile's output exactly.
        let single = doc(ACTOR_GET_PROFILE)["defs"]["main"]["output"]["schema"].clone();
        let view = &p["defs"]["profileView"];
        assert_eq!(view["required"], single["required"]);
        let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
        assert_eq!(keys(&view["properties"]), keys(&single["properties"]));
        assert_eq!(
            p["defs"]["notFound"]["required"],
            serde_json::json!(["did"])
        );
    }
}
