use bincode::Options;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum ClientMsg {
    Register { username: String, auth: Vec<u8>, pubkey: Vec<u8>, code: String },
    /// `pubkey`: X25519 || ML-KEM-1024 key. Accounts created before the post-quantum upgrade get theirs added here.
    Login { username: String, auth: Vec<u8>, pubkey: Vec<u8> },
    CreateGuild { name: String },
    JoinGuild { invite: String },
    CreateChannel { guild_id: i64, name: String, voice: bool },
    History { channel_id: i64 },
    Send { channel_id: i64, content: String, image: Option<Vec<u8>> },
    GetUser { id: i64 },
    GetAvatar { id: i64 },
    GetImage { id: i64 },
    SetProfile { display: String },
    SetAvatar { png: Vec<u8> },
    FriendRequest { username: String },
    FriendAccept { id: i64 },
    FriendRemove { id: i64 },
    OpenDm { id: i64 },
    EditMessage { id: i64, content: String },
    DeleteMessage { id: i64 },
    // ---- voice (DM calls and voice channels). Audio is end-to-end encrypted by the clients. ----
    /// Join (or start, in a DM) the call of a DM or voice channel.
    VoiceJoin { channel_id: i64 },
    VoiceLeave { channel_id: i64 },
    /// Callee refuses an incoming DM call.
    VoiceDecline { channel_id: i64 },
    VoiceMute { channel_id: i64, muted: bool },
    /// Sender key sealed (by the client) for one participant; the server only relays it.
    VoiceKey { channel_id: i64, to: i64, blob: Vec<u8> },
    /// One encrypted audio frame, relayed to everybody else in the call.
    VoiceData { channel_id: i64, data: Vec<u8> },
    // ---- group keys of server channels (end-to-end encrypted; the server only stores sealed blobs) ----
    /// The group key of a server, sealed (by a member's client) for one member with their pairwise key.
    GuildKeyPut { guild_id: i64, to: i64, blob: Vec<u8> },
    /// Fetch the group key that was sealed for me.
    GuildKeyGet { guild_id: i64 },
    /// A key holder asks which members still lack the key.
    GuildKeyNeeded { guild_id: i64 },
    /// "I am typing in this channel" (a cosmetic hint, no content; the client sends it at most every few seconds).
    Typing { channel_id: i64 },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UserInfo {
    pub id: i64,
    pub name: String,
    pub display: String,
    pub avatar_rev: i64,
    pub pubkey: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Msg {
    pub id: i64,
    pub channel_id: i64,
    pub author_id: i64,
    pub content: String,
    pub ts: i64,
    pub image_id: Option<i64>,
    pub edited: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ChannelInfo {
    pub id: i64,
    pub name: String,
    pub voice: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GuildInfo {
    pub id: i64,
    pub name: String,
    pub invite: String,
    pub owner: i64,
    pub channels: Vec<ChannelInfo>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DmInfo {
    pub channel_id: i64,
    pub user: UserInfo,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum ServerMsg {
    Authed { me: UserInfo },
    Error { msg: String },
    Guilds { guilds: Vec<GuildInfo> },
    History { channel_id: i64, messages: Vec<Msg> },
    New { msg: Msg },
    User { info: UserInfo },
    Avatar { id: i64, rev: i64, png: Vec<u8> },
    Image { id: i64, data: Vec<u8> },
    Friends { friends: Vec<UserInfo>, incoming: Vec<UserInfo>, outgoing: Vec<UserInfo> },
    Dms { dms: Vec<DmInfo> },
    DmOpened { channel_id: i64 },
    Edited { msg: Msg },
    Deleted { channel_id: i64, id: i64 },
    /// Who is in the call of this channel right now: (user id, muted). Empty = nobody.
    VoiceRoom { channel_id: i64, members: Vec<(i64, bool)> },
    /// Somebody started a DM call with you.
    VoiceRing { channel_id: i64, from: i64 },
    /// The ringing stopped: the caller hung up (`missed`) or somebody answered.
    VoiceRingEnd { channel_id: i64, missed: bool },
    /// The other side declined your DM call.
    VoiceDeclined { channel_id: i64, by: i64 },
    /// You were removed from the call (you joined another one, e.g. from a second device).
    VoiceEnded { channel_id: i64 },
    VoiceKey { channel_id: i64, from: i64, blob: Vec<u8> },
    VoiceData { channel_id: i64, from: i64, data: Vec<u8> },
    /// My sealed group key (empty `blob` and no `from` = nobody shared one yet).
    GuildKey { guild_id: i64, from: Option<UserInfo>, blob: Vec<u8> },
    /// Members that still lack the group key.
    GuildKeyNeeded { guild_id: i64, users: Vec<UserInfo> },
    /// Somebody is typing in this channel right now (never sent back to the typist).
    Typing { channel_id: i64, user: i64 },
}

const LIMIT: u64 = 16 * 1024 * 1024;

pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    bincode::DefaultOptions::new().with_limit(LIMIT).serialize(v).unwrap_or_default()
}

pub fn decode<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    bincode::DefaultOptions::new().with_limit(LIMIT).deserialize(b).ok()
}
