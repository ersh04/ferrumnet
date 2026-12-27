//! Durable room membership and the coordinator's address allocator.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::{
    config::{self, Member, ServerConfig, validate_members, validate_name},
    protocol::{RoomOperation, RoomReply, RoomRequest, Value32},
};

const DEFAULT_ROOM: &str = "default";
const MAX_ROOMS: usize = 256;

type Failure = (StatusCode, &'static str);

const UNAUTHORIZED: Failure = (StatusCode::UNAUTHORIZED, "invalid device credentials");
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

pub(super) struct Directory {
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
            // A static member may have been removed from server.toml during a restart.
            room.members.retain(|key| known.contains(key));
        }
        Ok(Self {
            catalog: Mutex::new(catalog),
            storage,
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
        let mut catalog = self.catalog.lock().expect("room catalog lock poisoned");
        let known = catalog.find(config, request.key);
        if let Some(member) = known
            && (!token.matches(member.token) || request.derp_key != member.derp_key)
        {
            return Err(UNAUTHORIZED);
        }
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
            } => {
                if known.is_none()
                    && !config
                        .room_creation_token
                        .zip(*creation_token)
                        .is_some_and(|(expected, supplied)| expected.matches(supplied))
                {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "a registered device or room creation token is required",
                    ));
                }
                check_name(room)?;
                let invite = match next.rooms.get(room) {
                    Some(existing) if existing.owner == request.key => existing.invite,
                    Some(_) => {
                        return Err((StatusCode::CONFLICT, "that room name is already in use"));
                    }
                    None if next.rooms.len() >= MAX_ROOMS => {
                        return Err((StatusCode::CONFLICT, "coordinator room limit reached"));
                    }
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
                            },
                        );
                        invite
                    }
                };
                let address = next.enroll(config, token, &request)?;
                next.rooms
                    .get_mut(room)
                    .expect("created room")
                    .members
                    .insert(request.key);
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
                let address = next.enroll(config, token, &request)?;
                next.rooms
                    .get_mut(room)
                    .expect("validated room")
                    .members
                    .insert(request.key);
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
}

impl Catalog {
    fn all_members<'a>(&'a self, config: &'a ServerConfig) -> impl Iterator<Item = &'a Member> {
        config.members.iter().chain(&self.members)
    }

    fn find<'a>(&'a self, config: &'a ServerConfig, key: Value32) -> Option<&'a Member> {
        self.all_members(config).find(|member| member.key == key)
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
