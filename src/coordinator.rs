//! Membership and endpoint exchange. The coordinator never receives WireGuard packets.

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
        LEASE, MAX_CANDIDATES, NetworkMap, OBSERVE_LEN, PeerInfo, SyncRequest, Value32,
        discovery_key, observation_ticket,
    },
};

struct Presence {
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
    registry: Mutex<Registry>,
    discovery_master: Value32,
    public_udp_port: u16,
}

/// The HTTP service and the observation socket have independent lifetimes until shutdown.
pub async fn serve(config: ServerConfig) -> Result<()> {
    config.validate()?;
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
        registry: Mutex::default(),
        discovery_master: Value32::random()?,
    });
    let app = routes(state.clone());
    tracing::info!(
        http = %tcp.local_addr()?, udp = %udp.local_addr()?,
        network = %state.config.network, derp = state.config.derp_url.is_some(),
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
        .route("/internal/derp/verify", post(verify_derp))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state)
}

async fn sync(
    State(state): State<Arc<Coordinator>>,
    headers: HeaderMap,
    Json(request): Json<SyncRequest>,
) -> Result<Response, StatusCode> {
    let member = state
        .config
        .members
        .iter()
        .find(|member| member.key == request.key)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(Value32::decode)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !token.matches(member.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if request.candidates.len() > MAX_CANDIDATES {
        return Err(StatusCode::BAD_REQUEST);
    }

    let new_ticket = Value32::random().map_err(|error| {
        tracing::error!(%error, "could not issue discovery ticket");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let now = Instant::now();
    let mut registry = state.registry.lock().expect("registry lock poisoned");
    let entry = registry.members.entry(member.key).or_insert(Presence {
        candidates: Vec::new(),
        observed: None,
        ticket: None,
        last_sync: now,
    });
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
    registry.tickets.insert(new_ticket, member.key);

    let peers = state
        .config
        .members
        .iter()
        .filter_map(|peer| {
            let entry = registry.members.get(&peer.key)?;
            if peer.key == member.key || now.duration_since(entry.last_sync) >= LEASE {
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
                discovery_key: discovery_key(state.discovery_master, member.key, peer.key),
            })
        })
        .collect();
    let map = NetworkMap {
        address: member.address,
        network: state.config.network,
        rendezvous_port: state.public_udp_port,
        ticket: new_ticket,
        derp_url: state.config.derp_url.clone(),
        peers,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(map)).into_response())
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
        && state
            .config
            .members
            .iter()
            .any(|member| Some(member.derp_key) == valid_key);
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

    fn test_server(derp_enabled: bool) -> Router {
        let config: ServerConfig = toml::from_str(&format!(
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
        .expect("valid fixture");
        config.validate().expect("valid configuration");
        routes(Arc::new(Coordinator {
            config,
            registry: Mutex::default(),
            discovery_master: Value32([4; 32]),
            public_udp_port: 3478,
        }))
    }

    async fn sync_request(app: Router, token: Value32) -> Response {
        let body = serde_json::to_string(&SyncRequest {
            key: Value32([1; 32]),
            candidates: vec![],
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
    async fn relay_policy_is_enforced_by_both_http_endpoints() {
        for enabled in [false, true] {
            let app = test_server(enabled);
            let unauthorized = sync_request(app.clone(), Value32([9; 32])).await;
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

            let response = sync_request(app.clone(), Value32([3; 32])).await;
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
}
