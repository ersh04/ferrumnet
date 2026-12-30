//! Device enrollment, room membership, and endpoint exchange.

mod rooms;

use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use tokio::net::{TcpListener, UdpSocket};

use crate::{
    config::{ServerConfig, valid_endpoint},
    protocol::{
        ENCRYPTION_HEADER, Encryption, LEASE, MAX_CANDIDATES, NetworkMap, OBSERVE_LEN, PeerInfo,
        RoomError, RoomOperation, RoomRequest, SessionKey, SyncRequest, Value32, discovery_key,
        observation_ticket,
    },
};

struct Presence {
    xchacha_session: Option<SessionKey>,
    last_sync: Instant,
    ticket: Option<Value32>,
    candidates: Vec<SocketAddrV4>,
    observed: Option<(SocketAddrV4, Instant)>,
}

#[derive(Default)]
struct Registry {
    members: HashMap<Value32, Presence>,
    tickets: HashMap<Value32, Value32>,
}

struct Coordinator {
    config: ServerConfig,
    encryption: Encryption,
    directory: rooms::Directory,
    registry: Mutex<Registry>,
    discovery_master: Value32,
    public_udp_port: u16,
}

/// The HTTP service and the observation socket have independent lifetimes until shutdown.
pub async fn serve(config: ServerConfig) -> Result<()> {
    serve_with_encryption(config, Encryption::default()).await
}

pub async fn serve_with_encryption(config: ServerConfig, encryption: Encryption) -> Result<()> {
    config.validate()?;
    let directory = rooms::Directory::open(&config)?;
    let tcp = TcpListener::bind(config.listen)
        .await
        .context("bind coordination HTTP")?;
    let udp = UdpSocket::bind(config.rendezvous_listen)
        .await
        .context("bind discovery UDP")?;
    let state = Arc::new(Coordinator {
        public_udp_port: config
            .rendezvous_public_port
            .unwrap_or(udp.local_addr()?.port()),
        config,
        encryption,
        directory,
        registry: Mutex::default(),
        discovery_master: Value32::random()?,
    });
    let app = routes(state.clone());
    tracing::info!(
        http = %tcp.local_addr()?, udp = %udp.local_addr()?,
        network = %state.config.network, derp = state.config.derp_url.is_some(),
        rooms = state.config.rooms_file.is_some(), encryption = %state.encryption,
        "coordinator ready"
    );

    let mut observation = tokio::spawn(observe(udp, state));
    let mut server = std::pin::pin!(async move {
        axum::serve(tcp, app)
            .with_graceful_shutdown(async {
                if let Err(error) = crate::shutdown().await {
                    tracing::error!(%error, "shutdown signal handler failed");
                }
            })
            .await
    });
    let result = tokio::select! {
        result = &mut server => result.context("coordination HTTP server"),
        result = &mut observation => result.context("UDP discovery task")?,
    };
    observation.abort();
    result
}

fn routes(state: Arc<Coordinator>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/sync", post(sync))
        .route("/v1/rooms", post(room_operation))
        .route("/internal/derp/verify", post(verify_derp))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state)
}

async fn sync(
    State(state): State<Arc<Coordinator>>,
    headers: HeaderMap,
    Json(request): Json<SyncRequest>,
) -> Result<Response, StatusCode> {
    let token = bearer_token(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let (address, visible) = state
        .directory
        .sync(&state.config, request.key, token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if request.candidates.len() > MAX_CANDIDATES {
        return Err(StatusCode::BAD_REQUEST);
    }

    if request.xchacha_key.is_some() != (state.encryption == Encryption::XChaCha20Poly1305) {
        return Ok((
            StatusCode::CONFLICT,
            [(header::CACHE_CONTROL, "no-store")],
            Json(state.encryption),
        )
            .into_response());
    }

    let new_ticket = Value32::random().map_err(|error| {
        tracing::error!(%error, "could not issue discovery ticket");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let now = Instant::now();
    let mut registry = state.registry.lock().expect("registry lock poisoned");
    let entry = registry.members.entry(request.key).or_insert(Presence {
        xchacha_session: None,
        candidates: Vec::new(),
        observed: None,
        ticket: None,
        last_sync: now,
    });
    if let Some(public) = request.xchacha_key
        && entry
            .xchacha_session
            .is_none_or(|session| session.public != public)
    {
        let epoch = Value32::random().map_err(|error| {
            tracing::error!(%error, "could not issue XChaCha20-Poly1305 session epoch");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        entry.xchacha_session = Some(SessionKey { public, epoch });
        entry.observed = None;
    }
    let xchacha_epoch = entry.xchacha_session.map(|session| session.epoch);
    entry.last_sync = now;
    entry.candidates = request
        .candidates
        .into_iter()
        .filter(|candidate| {
            valid_endpoint(candidate) && !state.config.network.contains(candidate.ip())
        })
        .collect();
    if let Some(old_ticket) = entry.ticket.replace(new_ticket) {
        registry.tickets.remove(&old_ticket);
    }
    registry.tickets.insert(new_ticket, request.key);

    let peers = visible
        .iter()
        .filter_map(|peer| {
            let entry = registry.members.get(&peer.key)?;
            if now.duration_since(entry.last_sync) >= LEASE {
                return None;
            }
            let mut candidates = Vec::new();
            if let Some((address, received)) = entry.observed
                && now.duration_since(received) < LEASE
            {
                candidates.push(address);
            }
            for &address in &entry.candidates {
                if !candidates.contains(&address) {
                    candidates.push(address);
                }
            }
            Some(PeerInfo {
                name: peer.name.clone(),
                address: peer.address,
                key: peer.key,
                derp_key: peer.derp_key,
                candidates,
                discovery_key: discovery_key(state.discovery_master, request.key, peer.key),
                xchacha_session: entry.xchacha_session,
            })
        })
        .collect();
    let map = NetworkMap {
        address,
        network: state.config.network,
        rendezvous_port: state.public_udp_port,
        ticket: new_ticket,
        derp_url: state.config.derp_url.clone(),
        encryption: state.encryption,
        xchacha_epoch,
        peers,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(map)).into_response())
}

fn bearer_token(headers: &HeaderMap) -> Option<Value32> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(Value32::decode)
}

async fn room_operation(
    State(state): State<Arc<Coordinator>>,
    headers: HeaderMap,
    Json(request): Json<RoomRequest>,
) -> Response {
    let result = match bearer_token(&headers) {
        None => Err((
            StatusCode::UNAUTHORIZED,
            "missing or invalid device credentials",
        )),
        Some(_)
            if headers
                .get(ENCRYPTION_HEADER)
                .is_some_and(|mode| mode != state.encryption.to_string().as_str()) =>
        {
            return (
                StatusCode::CONFLICT,
                [(header::CACHE_CONTROL, "no-store")],
                Json(RoomError {
                    message: format!("coordinator requires {} encryption", state.encryption),
                }),
            )
                .into_response();
        }
        Some(token)
            if matches!(
                &request.operation,
                RoomOperation::Create {
                    password: Some(_),
                    ..
                } | RoomOperation::JoinPassword { .. }
                    | RoomOperation::SetPassword { .. }
            ) =>
        {
            match state.directory.password_workers.clone().try_acquire_owned() {
                Ok(permit) => tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    state.directory.operate(&state.config, token, request)
                })
                .await
                .unwrap_or_else(|error| {
                    tracing::error!(%error, "password worker stopped");
                    Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "password operation failed",
                    ))
                }),
                Err(_) => Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "password service is busy; try again shortly",
                )),
            }
        }
        Some(token) => state.directory.operate(&state.config, token, request),
    };
    match result {
        Ok(reply) => ([(header::CACHE_CONTROL, "no-store")], Json(reply)).into_response(),
        Err((status, message)) => (
            status,
            Json(RoomError {
                message: message.into(),
            }),
        )
            .into_response(),
    }
}

async fn observe(socket: UdpSocket, state: Arc<Coordinator>) -> Result<()> {
    // The extra byte lets us detect truncated oversized datagrams.
    let mut buffer = [0; OBSERVE_LEN + 1];
    loop {
        let (size, from) = socket
            .recv_from(&mut buffer)
            .await
            .context("receive discovery UDP")?;
        let SocketAddr::V4(from) = from else { continue };
        if !valid_endpoint(&from) || state.config.network.contains(from.ip()) {
            continue;
        }
        let Some(ticket) = observation_ticket(&buffer[..size]) else {
            continue;
        };
        let mut registry = state.registry.lock().expect("registry lock poisoned");
        if let Some(key) = registry.tickets.remove(&ticket)
            && let Some(entry) = registry.members.get_mut(&key)
        {
            entry.ticket = None;
            if entry.last_sync.elapsed() < LEASE {
                entry.observed = Some((from, Instant::now()));
            }
        }
    }
}

#[derive(Deserialize)]
struct DerpAdmission {
    #[serde(rename = "NodePublic", alias = "nodePublic")]
    node_public: String,
}

async fn verify_derp(State(state): State<Arc<Coordinator>>, body: Bytes) -> Response {
    // derper posts JSON without requiring a Content-Type header.
    let valid_key = serde_json::from_slice::<DerpAdmission>(&body)
        .ok()
        .and_then(|request| {
            let encoded = request.node_public.strip_prefix("nodekey:")?;
            let mut key = [0; 32];
            hex::decode_to_slice(encoded, &mut key).ok()?;
            Some(Value32(key))
        });
    let allow = state.config.derp_url.is_some()
        && valid_key.is_some_and(|key| state.directory.has_derp_key(&state.config, key));
    Json(serde_json::json!({ "Allow": allow })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    fn test_config(derp_enabled: bool) -> ServerConfig {
        toml::from_str(&format!(
            r#"
listen = "127.0.0.1:8080"
rendezvous_listen = "127.0.0.1:3478"
network = "172.30.240.0/24"
{}
[[members]]
name = "alice"
address = "172.30.240.2"
key = "{}"
derp_key = "{}"
token = "{}"
"#,
            if derp_enabled {
                "derp_url = \"https://derp.example.com\""
            } else {
                ""
            },
            Value32([1; 32]),
            Value32([2; 32]),
            Value32([3; 32]),
        ))
        .expect("valid fixture")
    }

    fn test_server(config: ServerConfig) -> Router {
        test_server_with_encryption(config, Encryption::WireGuard)
    }

    fn test_server_with_encryption(config: ServerConfig, encryption: Encryption) -> Router {
        config.validate().expect("valid configuration");
        let directory = rooms::Directory::open(&config).expect("open directory");
        routes(Arc::new(Coordinator {
            config,
            encryption,
            directory,
            registry: Mutex::default(),
            discovery_master: Value32([4; 32]),
            public_udp_port: 3478,
        }))
    }

    async fn sync_request(app: Router, key: Value32, token: Value32) -> Response {
        sync_request_with_key(app, key, token, None).await
    }

    async fn sync_request_with_key(
        app: Router,
        key: Value32,
        token: Value32,
        xchacha_key: Option<Value32>,
    ) -> Response {
        let body = serde_json::to_string(&SyncRequest {
            key,
            candidates: vec![],
            xchacha_key,
        })
        .unwrap();
        app.oneshot(
            Request::post("/v1/sync")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn sync_enforces_encryption_and_publishes_xchacha_sessions() {
        let mut config = test_config(false);
        config.members.push(crate::config::Member {
            name: "bob".into(),
            address: "172.30.240.3".parse().unwrap(),
            key: Value32([5; 32]),
            derp_key: Value32([6; 32]),
            token: Value32([7; 32]),
        });
        let app = test_server_with_encryption(config, Encryption::XChaCha20Poly1305);
        let alice = Value32([1; 32]);
        let alice_token = Value32([3; 32]);
        let bob = Value32([5; 32]);
        let bob_token = Value32([7; 32]);
        let alice_public = Value32([8; 32]);
        let bob_public = Value32([9; 32]);

        let wrong_mode = sync_request(app.clone(), alice, alice_token).await;
        assert_eq!(wrong_mode.status(), StatusCode::CONFLICT);
        let body = to_bytes(wrong_mode.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Encryption>(&body).unwrap(),
            Encryption::XChaCha20Poly1305
        );

        let synchronize = |key, token, public| {
            let app = app.clone();
            async move {
                let response = sync_request_with_key(app, key, token, Some(public)).await;
                assert_eq!(response.status(), StatusCode::OK);
                let body = to_bytes(response.into_body(), 4096).await.unwrap();
                serde_json::from_slice::<NetworkMap>(&body).unwrap()
            }
        };
        let initial = synchronize(alice, alice_token, alice_public).await;
        assert!(initial.peers.is_empty());
        assert!(initial.xchacha_epoch.is_some());

        let bob_map = synchronize(bob, bob_token, bob_public).await;
        let session = bob_map.peers[0].xchacha_session.unwrap();
        assert!(session.public == alice_public);
        assert!(Some(session.epoch) == initial.xchacha_epoch);
        let repeated = synchronize(alice, alice_token, alice_public).await;
        assert!(repeated.xchacha_epoch == initial.xchacha_epoch);

        let next = synchronize(alice, alice_token, Value32([10; 32])).await;
        assert!(next.xchacha_epoch != initial.xchacha_epoch);
        let returned = synchronize(alice, alice_token, alice_public).await;
        assert!(returned.xchacha_epoch != initial.xchacha_epoch);
        assert!(returned.xchacha_epoch != next.xchacha_epoch);

        let wireguard = test_server(test_config(false));
        let conflict =
            sync_request_with_key(wireguard, alice, alice_token, Some(alice_public)).await;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let body = to_bytes(conflict.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Encryption>(&body).unwrap(),
            Encryption::WireGuard
        );
    }

    #[tokio::test]
    async fn relay_policy_is_enforced_by_both_http_endpoints() {
        for enabled in [false, true] {
            let app = test_server(test_config(enabled));
            let unauthorized = sync_request(app.clone(), Value32([1; 32]), Value32([9; 32])).await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

            let response = sync_request(app.clone(), Value32([1; 32]), Value32([3; 32])).await;
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            let map: NetworkMap = serde_json::from_slice(&body).unwrap();
            assert_eq!(map.derp_url.is_some(), enabled);

            for member in [false, true] {
                let key = if member { [2; 32] } else { [9; 32] };
                let request = Request::post("/internal/derp/verify")
                    .body(Body::from(
                        serde_json::json!({
                            "NodePublic": format!("nodekey:{}", hex::encode(key))
                        })
                        .to_string(),
                    ))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                let body = to_bytes(response.into_body(), 4096).await.unwrap();
                let decision: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(decision["Allow"], enabled && member);
            }
        }
    }

    async fn room_request(
        app: &Router,
        device: u8,
        operation: crate::protocol::RoomOperation,
    ) -> Response {
        room_request_with_mac(app, device, operation, None).await
    }

    async fn room_request_with_mac(
        app: &Router,
        device: u8,
        operation: RoomOperation,
        room_mac: Option<Value32>,
    ) -> Response {
        let body = serde_json::to_string(&RoomRequest {
            key: Value32([device; 32]),
            derp_key: Value32([device + 32; 32]),
            name: Some(format!("device-{device}")),
            room_mac,
            operation,
        })
        .unwrap();
        app.clone()
            .oneshot(
                Request::post("/v1/rooms")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", Value32([device + 64; 32])),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn room_reply(
        app: &Router,
        device: u8,
        operation: crate::protocol::RoomOperation,
    ) -> crate::protocol::RoomReply {
        let response = room_request(app, device, operation).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn peer_addresses(
        app: &Router,
        device: u8,
    ) -> (
        std::net::Ipv4Addr,
        std::collections::BTreeSet<std::net::Ipv4Addr>,
    ) {
        let response = sync_request(
            app.clone(),
            Value32([device; 32]),
            Value32([device + 64; 32]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let map: NetworkMap = serde_json::from_slice(&body).unwrap();
        (
            map.address,
            map.peers.into_iter().map(|peer| peer.address).collect(),
        )
    }

    #[tokio::test]
    async fn protected_room_creation_enrolls_the_owner_and_applies_server_policy() -> Result<()> {
        use crate::protocol::RoomOperation::{Create, JoinPassword};

        let temp = tempfile::tempdir()?;
        let bootstrap = Value32([8; 32]);
        let config = |public| {
            let mut config = test_config(false);
            config.rooms_file = Some(temp.path().join("rooms.toml"));
            config.room_creation_token = Some(bootstrap);
            config.allow_public_room_creation = public;
            config
        };
        let app = test_server(config(false));
        const OWNER: u8 = 20;
        const GUEST: u8 = 21;
        const NEWCOMER: u8 = 22;
        const PASSWORD: &str = "test creation password";
        const OTHER: &str = "test replacement password";
        let create = |room: &str, password: Option<&str>, creation_token| Create {
            room: room.into(),
            password: password.map(str::to_owned),
            creation_token,
        };

        assert_eq!(
            room_request(&app, OWNER, create("lan", Some(PASSWORD), None))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            room_request(&app, OWNER, create("lan", Some("short"), Some(bootstrap)))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let sync = sync_request(app.clone(), Value32([OWNER; 32]), Value32([OWNER + 64; 32])).await;
        assert_eq!(sync.status(), StatusCode::UNAUTHORIZED);

        let owner = room_reply(&app, OWNER, create("lan", Some(PASSWORD), Some(bootstrap))).await;
        assert_eq!(owner.rooms, ["lan"]);
        assert!(owner.invite.is_some());
        assert_eq!(peer_addresses(&app, OWNER).await.0, owner.address);
        assert_eq!(
            room_request(&app, OWNER, create("lan", Some(OTHER), None))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        drop(app);

        let app = test_server(config(true));
        let guest = room_reply(
            &app,
            GUEST,
            JoinPassword {
                room: "lan".into(),
                password: PASSWORD.into(),
            },
        )
        .await;
        assert_eq!(guest.rooms, ["lan"]);
        assert_ne!(guest.address, owner.address);
        assert_eq!(
            room_request(&app, NEWCOMER, create("public", None, None))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let created = room_reply(&app, NEWCOMER, create("public", Some(PASSWORD), None)).await;
        assert_eq!(created.rooms, ["public"]);
        Ok(())
    }

    #[tokio::test]
    async fn hardware_reservation_survives_leave_and_restart_and_is_room_scoped() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let config = || {
            let mut config = test_config(false);
            config.rooms_file = Some(temp.path().join("rooms.toml"));
            config.allow_public_room_creation = true;
            config
        };
        let app = test_server(config());
        const OWNER: u8 = 20;
        const MEMBER: u8 = 21;
        const OTHER: u8 = 22;
        let mac = Value32([33; 32]);
        let create = |room: &str| RoomOperation::Create {
            room: room.into(),
            password: Some("example room password".into()),
            creation_token: None,
        };
        let join = |room: &str| RoomOperation::JoinPassword {
            room: room.into(),
            password: "example room password".into(),
        };
        room_reply(&app, OWNER, create("lan")).await;
        room_reply(&app, OWNER, create("games")).await;
        let first = room_request_with_mac(&app, MEMBER, join("lan"), Some(mac)).await;
        assert_eq!(first.status(), StatusCode::OK);
        let before = peer_addresses(&app, MEMBER).await.0;
        room_reply(&app, MEMBER, RoomOperation::Leave { room: "lan".into() }).await;
        drop(app);

        let app = test_server(config());
        let collision = room_request_with_mac(&app, OTHER, join("lan"), Some(mac)).await;
        assert_eq!(collision.status(), StatusCode::OK);
        let replacement = peer_addresses(&app, OTHER).await.0;
        assert_ne!(replacement, before);
        let separate = room_request_with_mac(&app, OTHER, join("games"), Some(mac)).await;
        assert_eq!(separate.status(), StatusCode::OK);
        assert_eq!(peer_addresses(&app, OTHER).await.0, replacement);
        drop(app);

        let snapshot: toml::Value = crate::config::read(&temp.path().join("rooms.toml"))?;
        let reservations = &snapshot["rooms"]["lan"]["hardware_reservations"];
        assert_eq!(
            reservations[&mac.to_string()].as_str(),
            Some(Value32([MEMBER; 32]).to_string().as_str())
        );
        let app = test_server(config());
        let recovered = room_request_with_mac(&app, MEMBER, join("lan"), Some(mac)).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        assert_eq!(peer_addresses(&app, MEMBER).await.0, before);
        let repeated = room_request_with_mac(&app, OTHER, join("lan"), Some(mac)).await;
        assert_eq!(repeated.status(), StatusCode::OK);
        assert_eq!(peer_addresses(&app, OTHER).await.0, replacement);
        Ok(())
    }

    #[tokio::test]
    async fn rooms_enroll_devices_isolate_peers_and_survive_restart() -> Result<()> {
        use crate::protocol::RoomOperation::{
            Create, Join, JoinPassword, Leave, List, SetPassword,
        };

        struct TestDirectory(std::path::PathBuf);
        impl Drop for TestDirectory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let temp = TestDirectory(
            std::env::temp_dir().join(format!("ferrumnet-test-{}", Value32::random()?)),
        );
        std::fs::create_dir(&temp.0)?;
        let bootstrap = Value32([8; 32]);
        let config = || {
            let mut config = test_config(true);
            config.rooms_file = Some(temp.0.join("rooms.toml"));
            config.room_creation_token = Some(bootstrap);
            config
        };
        let app = test_server(config());
        const ALICE: u8 = 20;
        const BOB: u8 = 21;
        const CAROL: u8 = 22;
        let create = |room: &str, creation_token| Create {
            room: room.into(),
            creation_token,
            password: None,
        };
        let join = |room: &str, invite| Join {
            room: room.into(),
            invite,
        };

        assert_eq!(
            room_request(&app, ALICE, create("lan", None))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        const PASSWORD: &str = "test network password";
        const NEW_PASSWORD: &str = "test updated network password";
        let set_password = |password: &str| SetPassword {
            room: "lan".into(),
            password: password.into(),
        };
        let join_password = |password: &str| JoinPassword {
            room: "lan".into(),
            password: password.into(),
        };

        let alice = room_reply(&app, ALICE, create("lan", Some(bootstrap))).await;
        let lan_invite = alice.invite.unwrap();
        let retry = room_reply(&app, ALICE, create("lan", None)).await;
        assert!(retry.invite == Some(lan_invite));
        assert_eq!(retry.address, alice.address);
        assert_eq!(
            room_request(&app, BOB, join("lan", Value32([9; 32])))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let unauthorized =
            sync_request(app.clone(), Value32([BOB; 32]), Value32([BOB + 64; 32])).await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        assert_eq!(
            room_request(&app, BOB, join_password(PASSWORD))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            room_request(&app, ALICE, set_password("short"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        room_reply(&app, ALICE, set_password(PASSWORD)).await;
        assert_eq!(
            room_request(&app, BOB, join_password("wrong password"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sync_request(app.clone(), Value32([BOB; 32]), Value32([BOB + 64; 32]))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let bob = room_reply(&app, BOB, join("lan", lan_invite)).await;
        assert_eq!(
            room_request(&app, BOB, set_password(PASSWORD))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        room_reply(&app, ALICE, set_password(NEW_PASSWORD)).await;
        assert_eq!(
            room_request(&app, CAROL, join_password(PASSWORD))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        const DAVE: u8 = 23;
        let dave = room_reply(&app, DAVE, join_password(NEW_PASSWORD)).await;
        assert_eq!(dave.rooms, ["lan"]);
        peer_addresses(&app, ALICE).await;
        peer_addresses(&app, BOB).await;
        assert_eq!(
            peer_addresses(&app, DAVE).await.1,
            [alice.address, bob.address].into()
        );
        room_reply(&app, DAVE, Leave { room: "lan".into() }).await;

        let carol = room_reply(&app, CAROL, create("games", Some(bootstrap))).await;
        let (_, peers) = peer_addresses(&app, CAROL).await;
        assert!(peers.is_empty());
        peer_addresses(&app, BOB).await;
        assert_eq!(peer_addresses(&app, ALICE).await.1, [bob.address].into());
        assert_eq!(peer_addresses(&app, CAROL).await.1, [].into());

        let reply = room_reply(&app, BOB, join("games", carol.invite.unwrap())).await;
        assert_eq!(reply.rooms, ["games", "lan"]);
        assert_eq!(reply.address, bob.address);
        assert_eq!(
            peer_addresses(&app, BOB).await.1,
            [alice.address, carol.address].into()
        );
        assert_eq!(peer_addresses(&app, ALICE).await.1, [bob.address].into());
        assert_eq!(peer_addresses(&app, CAROL).await.1, [bob.address].into());

        room_reply(&app, BOB, Leave { room: "lan".into() }).await;
        assert!(peer_addresses(&app, ALICE).await.1.is_empty());
        let saved = std::fs::read_to_string(temp.0.join("rooms.toml"))?;
        assert!(saved.contains("$argon2id$"));
        assert!(!saved.contains(PASSWORD));
        assert!(!saved.contains(NEW_PASSWORD));
        drop(app);
        let restarted = test_server(config());
        let reply = room_reply(&restarted, BOB, List).await;
        assert_eq!(reply.address, bob.address);
        assert_eq!(reply.rooms, ["games"]);
        peer_addresses(&restarted, CAROL).await;
        assert_eq!(
            peer_addresses(&restarted, BOB).await.1,
            [carol.address].into()
        );
        assert!(peer_addresses(&restarted, ALICE).await.1.is_empty());
        let dave_rejoined = room_reply(&restarted, DAVE, join_password(NEW_PASSWORD)).await;
        assert_eq!(dave_rejoined.address, dave.address);
        let derp_request = Request::post("/internal/derp/verify").body(Body::from(
            serde_json::json!({"NodePublic": format!("nodekey:{}", hex::encode([BOB + 32; 32]))})
                .to_string(),
        ))?;
        let derp_response = restarted.oneshot(derp_request).await?;
        let decision: serde_json::Value =
            serde_json::from_slice(&to_bytes(derp_response.into_body(), 4096).await?)?;
        assert_eq!(decision["Allow"], true);
        Ok(())
    }
}
