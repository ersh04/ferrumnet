//! Durable room membership and the coordinator's address allocator.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{
    config::{self, Member, ServerConfig, validate_members, validate_name},
    protocol::{RoomOperation, RoomReply, RoomRequest, Value32},
};

const DEFAULT_ROOM: &str = "default";
const MAX_ROOMS: usize = 256;
const PASSWORD_WINDOW: Duration = Duration::from_secs(60);
const PASSWORD_ATTEMPTS: u8 = 12;
const ARGON_MEMORY_KIB: u32 = 19 * 1024;
const ARGON_ITERATIONS: u32 = 2;
const ARGON_LANES: u32 = 1;

type Failure = (StatusCode, &'static str);

const UNAUTHORIZED: Failure = (StatusCode::UNAUTHORIZED, "invalid device credentials");
const BAD_PASSWORD: Failure = (StatusCode::UNAUTHORIZED, "invalid network name or password");
const PASSWORD_RATE_LIMIT: Failure = (
    StatusCode::TOO_MANY_REQUESTS,
    "too many password attempts for this network; try again in a minute",
);
const ROOM_OWNER_REQUIRED: Failure = (
    StatusCode::FORBIDDEN,
    "only the room owner can change its password",
);
const ROOM_EXISTS: Failure = (StatusCode::CONFLICT, "that room name is already in use");
const ROOM_LIMIT: Failure = (StatusCode::CONFLICT, "coordinator room limit reached");
const INVALID_PASSWORD: Failure = (
    StatusCode::BAD_REQUEST,
    "password must contain at least 8 characters and at most 128 bytes",
);
const INVALID_ROOM: Failure = (StatusCode::BAD_REQUEST, "invalid or reserved room name");
const SAVE_FAILED: Failure = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "could not save room membership",
);

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Room {
    owner: Value32,
    invite: Value32,
    members: BTreeSet<Value32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    hardware_reservations: BTreeMap<String, Value32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_hash: Option<String>,
}

#[derive(Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    #[serde(default)]
    members: Vec<Member>,
    #[serde(default)]
    rooms: BTreeMap<String, Room>,
}

struct Storage {
    path: PathBuf,
    // Keep an independent lock file open while replacing snapshots of the catalog.
    _lock: File,
}

impl Storage {
    fn open(path: &Path) -> Result<Self> {
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock = private_file()
            .create(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("open room state lock for {}", path.display()))?;
        lock.try_lock()
            .with_context(|| format!("lock room state {}", path.display()))?;
        Ok(Self {
            path: path.into(),
            _lock: lock,
        })
    }

    fn save(&self, catalog: &Catalog) -> Result<()> {
        let contents = toml::to_string_pretty(catalog)?;
        let mut staged = self.path.as_os_str().to_owned();
        staged.push(format!(".{}.tmp", Value32::random()?));
        let staged = PathBuf::from(staged);
        let mut file = private_file()
            .create_new(true)
            .open(&staged)
            .context("create room state snapshot")?;
        let write_result = file
            .write_all(contents.as_bytes())
            .and_then(|_| file.sync_all());
        // Close before rename so the snapshot can also be installed on Windows.
        drop(file);
        let result = write_result.and_then(|_| fs::rename(&staged, &self.path));
        if result.is_err() {
            let _ = fs::remove_file(&staged);
        }
        result.with_context(|| format!("save room state {}", self.path.display()))
    }
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

struct AttemptWindow {
    started: Instant,
    attempts: u8,
}

pub(super) struct Directory {
    pub(super) password_workers: Arc<Semaphore>,
    password_attempts: Mutex<HashMap<String, AttemptWindow>>,
    catalog: Mutex<Catalog>,
    storage: Option<Storage>,
}

impl Directory {
    pub(super) fn open(config: &ServerConfig) -> Result<Self> {
        let storage = config
            .rooms_file
            .as_deref()
            .map(Storage::open)
            .transpose()?;
        let mut catalog = match &storage {
            Some(storage) if storage.path.try_exists()? => config::read::<Catalog>(&storage.path)?,
            _ => Catalog::default(),
        };
        validate_members(
            config.network,
            config.members.iter().chain(&catalog.members),
        )
        .context("validate room assignments against configured members")?;
        let known: HashSet<_> = catalog
            .all_members(config)
            .map(|member| member.key)
            .collect();
        for (name, room) in &mut catalog.rooms {
            ensure!(
                valid_room_name(name) && room.invite.0 != [0; 32],
                "invalid room in state file"
            );
            if let Some(hash) = &room.password_hash {
                ensure!(
                    parse_verifier(hash).is_some(),
                    "invalid room password verifier in state file"
                );
            }
            // A static member may have been removed from server.toml during a restart.
            room.members.retain(|key| known.contains(key));
            room.hardware_reservations
                .retain(|_, key| known.contains(key));
        }
        Ok(Self {
            catalog: Mutex::new(catalog),
            storage,
            password_workers: Arc::new(Semaphore::new(2)),
            password_attempts: Mutex::default(),
        })
    }

    pub(super) fn sync(
        &self,
        config: &ServerConfig,
        key: Value32,
        token: Value32,
    ) -> Option<(Ipv4Addr, Vec<Member>)> {
        let catalog = self.catalog.lock().expect("room catalog lock poisoned");
        let member = catalog
            .find(config, key)
            .filter(|member| token.matches(member.token))?;
        let mut visible = HashSet::new();
        if catalog.static_member(config, key) {
            visible.extend(config.members.iter().map(|member| member.key));
        }
        for room in catalog
            .rooms
            .values()
            .filter(|room| room.members.contains(&key))
        {
            visible.extend(room.members.iter().copied());
        }
        visible.remove(&key);
        let peers = catalog
            .all_members(config)
            .filter(|member| visible.contains(&member.key))
            .cloned()
            .collect();
        Some((member.address, peers))
    }

    pub(super) fn has_derp_key(&self, config: &ServerConfig, key: Value32) -> bool {
        let catalog = self.catalog.lock().expect("room catalog lock poisoned");
        catalog
            .all_members(config)
            .any(|member| member.derp_key == key)
    }

    pub(super) fn operate(
        &self,
        config: &ServerConfig,
        token: Value32,
        request: RoomRequest,
    ) -> Result<RoomReply, Failure> {
        let storage = self.storage.as_ref().ok_or((
            StatusCode::FORBIDDEN,
            "room enrollment is disabled on this coordinator",
        ))?;
        let prepared_password = self.prepare_password(config, token, &request)?;
        let mut catalog = self.catalog.lock().expect("room catalog lock poisoned");
        let known = catalog.authenticate(config, token, &request)?;
        if matches!(&request.operation, RoomOperation::List) {
            let address = known.ok_or(UNAUTHORIZED)?.address;
            return Ok(catalog.reply(config, request.key, address, None));
        }

        // Publish the change only after its complete snapshot has been written.
        let mut next = catalog.clone();
        let (address, invite) = match &request.operation {
            RoomOperation::Create {
                room,
                creation_token,
                password,
            } => {
                let password_protected = password.is_some();
                check_create(config, known.is_some(), *creation_token, password_protected)?;
                check_name(room)?;
                let invite = match next.rooms.get(room) {
                    Some(existing) if !password_protected && existing.owner == request.key => {
                        existing.invite
                    }
                    Some(_) => return Err(ROOM_EXISTS),
                    None if next.rooms.len() >= MAX_ROOMS => return Err(ROOM_LIMIT),
                    None => {
                        let invite = Value32::random().map_err(|error| {
                            tracing::error!(%error, "could not generate room invitation");
                            SAVE_FAILED
                        })?;
                        next.rooms.insert(
                            room.clone(),
                            Room {
                                owner: request.key,
                                invite,
                                members: BTreeSet::new(),
                                hardware_reservations: BTreeMap::new(),
                                password_hash: prepared_password,
                            },
                        );
                        invite
                    }
                };
                let address = next.join(config, token, &request, room)?;
                (address, Some(invite))
            }
            RoomOperation::Join { room, invite } => {
                check_name(room)?;
                if !next
                    .rooms
                    .get(room)
                    .is_some_and(|entry| entry.invite.matches(*invite))
                {
                    return Err((StatusCode::UNAUTHORIZED, "invalid room name or invitation"));
                }
                (next.join(config, token, &request, room)?, None)
            }
            RoomOperation::JoinPassword { room, .. } => {
                let current = next
                    .rooms
                    .get(room)
                    .and_then(|entry| entry.password_hash.as_deref());
                if !prepared_password
                    .as_deref()
                    .is_some_and(|verified| current == Some(verified))
                {
                    return Err(BAD_PASSWORD);
                }
                (next.join(config, token, &request, room)?, None)
            }
            RoomOperation::SetPassword { room, .. } => {
                let address = known.ok_or(UNAUTHORIZED)?.address;
                let entry = next
                    .rooms
                    .get_mut(room)
                    .filter(|entry| entry.owner == request.key)
                    .ok_or(ROOM_OWNER_REQUIRED)?;
                entry.password_hash = Some(prepared_password.expect("password verifier prepared"));
                (address, None)
            }
            RoomOperation::Leave { room } => {
                let address = known.ok_or(UNAUTHORIZED)?.address;
                check_name(room)?;
                if let Some(room) = next.rooms.get_mut(room) {
                    room.members.remove(&request.key);
                }
                (address, None)
            }
            RoomOperation::List => unreachable!("read-only action handled above"),
        };
        let reply = next.reply(config, request.key, address, invite);
        if next != *catalog {
            storage.save(&next).map_err(|error| {
                tracing::error!(%error, "room state update failed");
                SAVE_FAILED
            })?;
            *catalog = next;
        }
        Ok(reply)
    }
    // Do the expensive password work outside the catalog lock.
    fn prepare_password(
        &self,
        config: &ServerConfig,
        token: Value32,
        request: &RoomRequest,
    ) -> Result<Option<String>, Failure> {
        match &request.operation {
            RoomOperation::JoinPassword { room, password } => {
                if !valid_room_name(room) || !valid_password(password) {
                    return Err(BAD_PASSWORD);
                }
                let verifier = {
                    let catalog = self.catalog.lock().expect("room catalog lock poisoned");
                    catalog.authenticate(config, token, request)?;
                    catalog
                        .rooms
                        .get(room)
                        .and_then(|entry| entry.password_hash.clone())
                        .ok_or(BAD_PASSWORD)?
                };
                let epoch = self.reserve_attempt(room)?;
                let verified = parse_verifier(&verifier).is_some_and(|hash| {
                    hasher().verify_password(password.as_bytes(), &hash).is_ok()
                });
                if !verified {
                    return Err(BAD_PASSWORD);
                }
                let mut limits = self
                    .password_attempts
                    .lock()
                    .expect("password rate lock poisoned");
                if let Some(window) = limits.get_mut(room)
                    && window.started == epoch
                {
                    window.attempts = window.attempts.saturating_sub(1);
                }
                Ok(Some(verifier))
            }
            RoomOperation::Create {
                room,
                creation_token,
                password: Some(password),
            } => {
                check_name(room)?;
                if !valid_password(password) {
                    return Err(INVALID_PASSWORD);
                }
                {
                    let catalog = self.catalog.lock().expect("room catalog lock poisoned");
                    let known = catalog.authenticate(config, token, request)?;
                    check_create(config, known.is_some(), *creation_token, true)?;
                    if catalog.rooms.contains_key(room) {
                        return Err(ROOM_EXISTS);
                    }
                    if catalog.rooms.len() >= MAX_ROOMS {
                        return Err(ROOM_LIMIT);
                    }
                }
                hash_password(password).map(Some)
            }
            RoomOperation::SetPassword { room, password } => {
                check_name(room)?;
                if !valid_password(password) {
                    return Err(INVALID_PASSWORD);
                }
                {
                    let catalog = self.catalog.lock().expect("room catalog lock poisoned");
                    catalog
                        .authenticate(config, token, request)?
                        .ok_or(UNAUTHORIZED)?;
                    if !catalog
                        .rooms
                        .get(room)
                        .is_some_and(|entry| entry.owner == request.key)
                    {
                        return Err(ROOM_OWNER_REQUIRED);
                    }
                }
                hash_password(password).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn reserve_attempt(&self, room: &str) -> Result<Instant, Failure> {
        let now = Instant::now();
        let mut attempts = self
            .password_attempts
            .lock()
            .expect("password rate lock poisoned");
        let window = attempts.entry(room.into()).or_insert(AttemptWindow {
            started: now,
            attempts: 0,
        });
        if now.duration_since(window.started) >= PASSWORD_WINDOW {
            *window = AttemptWindow {
                started: now,
                attempts: 0,
            };
        }
        if window.attempts >= PASSWORD_ATTEMPTS {
            return Err(PASSWORD_RATE_LIMIT);
        }
        window.attempts += 1;
        Ok(window.started)
    }
}

fn check_create(
    config: &ServerConfig,
    enrolled: bool,
    creation_token: Option<Value32>,
    password_protected: bool,
) -> Result<(), Failure> {
    if enrolled
        || (password_protected && config.allow_public_room_creation)
        || config
            .room_creation_token
            .zip(creation_token)
            .is_some_and(|(expected, supplied)| expected.matches(supplied))
    {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "a registered device profile or server room creation token is required",
        ))
    }
}

fn hash_password(password: &str) -> Result<String, Failure> {
    let random = Value32::random().map_err(|error| {
        tracing::error!(%error, "could not generate room password salt");
        SAVE_FAILED
    })?;
    let salt = SaltString::encode_b64(&random.0[..16]).map_err(|_| SAVE_FAILED)?;
    let encoded = hasher()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| SAVE_FAILED)?;
    Ok(encoded.to_string())
}

fn valid_password(password: &str) -> bool {
    password.len() <= 128 && password.chars().count() >= 8
}

fn hasher() -> Argon2<'static> {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_ITERATIONS, ARGON_LANES, None)
        .expect("valid Argon2id parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Only accept the supported verifier and memory settings when loading the state file.
fn parse_verifier(encoded: &str) -> Option<PasswordHash<'_>> {
    let hash = PasswordHash::new(encoded).ok()?;
    (hash.algorithm.as_str() == "argon2id"
        && hash.version == Some(19)
        && hash.params.get_decimal("m") == Some(ARGON_MEMORY_KIB)
        && hash.params.get_decimal("t") == Some(ARGON_ITERATIONS)
        && hash.params.get_decimal("p") == Some(ARGON_LANES)
        && hash.salt.is_some()
        && hash.hash.is_some())
    .then_some(hash)
}

impl Catalog {
    fn all_members<'a>(&'a self, config: &'a ServerConfig) -> impl Iterator<Item = &'a Member> {
        config.members.iter().chain(&self.members)
    }

    fn find<'a>(&'a self, config: &'a ServerConfig, key: Value32) -> Option<&'a Member> {
        self.all_members(config).find(|member| member.key == key)
    }

    fn authenticate<'a>(
        &'a self,
        config: &'a ServerConfig,
        token: Value32,
        request: &RoomRequest,
    ) -> Result<Option<&'a Member>, Failure> {
        let member = self.find(config, request.key);
        if member.is_some_and(|member| {
            !token.matches(member.token) || request.derp_key != member.derp_key
        }) {
            return Err(UNAUTHORIZED);
        }
        Ok(member)
    }

    fn join(
        &mut self,
        config: &ServerConfig,
        token: Value32,
        request: &RoomRequest,
        room: &str,
    ) -> Result<Ipv4Addr, Failure> {
        let address = self.enroll(config, token, request)?;
        let room = self.rooms.get_mut(room).expect("validated room");
        // A hardware identifier is a reservation, while the saved keys prove ownership.
        if let Some(mac) = request.room_mac
            && !room
                .hardware_reservations
                .values()
                .any(|key| *key == request.key)
        {
            let slot = room
                .hardware_reservations
                .entry(mac.to_string())
                .or_insert(request.key);
            if *slot != request.key {
                return Err((
                    StatusCode::CONFLICT,
                    "this device has a reserved room address; reconnect with its original profile",
                ));
            }
        }
        room.members.insert(request.key);
        Ok(address)
    }

    fn static_member(&self, config: &ServerConfig, key: Value32) -> bool {
        config.members.iter().any(|member| member.key == key)
    }

    fn reply(
        &self,
        config: &ServerConfig,
        key: Value32,
        address: Ipv4Addr,
        invite: Option<Value32>,
    ) -> RoomReply {
        let mut rooms = Vec::new();
        if self.static_member(config, key) {
            rooms.push(DEFAULT_ROOM.into());
        }
        rooms.extend(
            self.rooms
                .iter()
                .filter(|(_, room)| room.members.contains(&key))
                .map(|(name, _)| name.clone()),
        );
        RoomReply {
            address,
            rooms,
            invite,
        }
    }

    fn enroll(
        &mut self,
        config: &ServerConfig,
        token: Value32,
        request: &RoomRequest,
    ) -> Result<Ipv4Addr, Failure> {
        if let Some(member) = self.find(config, request.key) {
            return Ok(member.address);
        }
        let name = request
            .name
            .as_deref()
            .filter(|name| validate_name(name).is_ok())
            .ok_or((
                StatusCode::BAD_REQUEST,
                "a valid device name is required for enrollment",
            ))?;
        if request.key.0 == [0; 32]
            || request.derp_key.0 == [0; 32]
            || token.0 == [0; 32]
            || request.key == request.derp_key
        {
            return Err((StatusCode::BAD_REQUEST, "invalid device keys or token"));
        }

        let mut used = HashSet::new();
        for member in self.all_members(config) {
            if member.key == request.derp_key
                || member.derp_key == request.key
                || member.derp_key == request.derp_key
                || token.matches(member.token)
            {
                return Err((
                    StatusCode::CONFLICT,
                    "device credentials are already registered",
                ));
            }
            used.insert(member.address);
        }
        let address = config
            .network
            .hosts()
            .find(|address| !used.contains(address))
            .ok_or((
                StatusCode::CONFLICT,
                "the coordinator subnet has no free client addresses",
            ))?;
        self.members.push(Member {
            name: name.into(),
            address,
            key: request.key,
            derp_key: request.derp_key,
            token,
        });
        Ok(address)
    }
}

fn valid_room_name(room: &str) -> bool {
    room != DEFAULT_ROOM && room.trim() == room && validate_name(room).is_ok()
}

fn check_name(room: &str) -> Result<(), Failure> {
    if valid_room_name(room) {
        Ok(())
    } else {
        Err(INVALID_ROOM)
    }
}
