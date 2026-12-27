//! An independent DERP session carrying only BoringTun ciphertext.

use std::{future, time::Duration};

use anyhow::{Context, Result};
use ferrumnet::protocol::{MAX_CIPHERTEXT, Value32};
use socket2::{SockRef, TcpKeepalive};
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
    task::JoinHandle,
    time,
};
use ts_derp::DefaultClient;
use ts_http_util::Client as _;
use ts_keys::{NodeKeyPair, NodePrivateKey};
use url::Url;

const IO_TIMEOUT: Duration = Duration::from_secs(8);
const QUEUE_SIZE: usize = 128;

pub struct RelayPacket {
    pub peer: Value32,
    pub ciphertext: Vec<u8>,
}

pub struct Relay {
    pub url: Url,
    outgoing: mpsc::Sender<RelayPacket>,
    incoming: mpsc::Receiver<RelayPacket>,
    ready: watch::Receiver<bool>,
    task: JoinHandle<()>,
}

impl Relay {
    pub fn start(url: Url, private: Value32) -> Self {
        let (outgoing, outgoing_rx) = mpsc::channel(QUEUE_SIZE);
        let (incoming_tx, incoming) = mpsc::channel(QUEUE_SIZE);
        let (ready_tx, ready) = watch::channel(false);
        let task = tokio::spawn(run(
            url.clone(),
            private,
            outgoing_rx,
            incoming_tx,
            ready_tx,
        ));
        Self {
            url,
            outgoing,
            incoming,
            ready,
            task,
        }
    }

    pub fn ready(&self) -> bool {
        *self.ready.borrow()
    }

    pub fn send(&self, peer: Value32, ciphertext: &[u8]) {
        if self.ready() {
            let _ = self.outgoing.try_send(RelayPacket {
                peer,
                ciphertext: ciphertext.to_vec(),
            });
        }
    }

    pub async fn receive(relay: Option<&mut Self>) -> RelayPacket {
        if let Some(relay) = relay
            && let Some(packet) = relay.incoming.recv().await
        {
            return packet;
        }
        future::pending().await
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn connect(url: &Url, keys: &NodeKeyPair) -> Result<DefaultClient> {
    let host = match url.host().context("missing DERP host")? {
        url::Host::Domain(host) => host.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    let tcp = TcpStream::connect((
        host.as_str(),
        url.port_or_known_default().context("missing DERP port")?,
    ))
    .await
    .context("connect DERP TCP")?;
    tcp.set_nodelay(true)?;
    // Detect a silent relay or proxy even when there are no tunnel packets to send.
    SockRef::from(&tcp)
        .set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(30)))?;
    let upgrade = url.join("derp")?;
    let request = ts_http_util::make_upgrade_req(&upgrade, "DERP", None)?;
    // Only the explicit loopback development mode can use cleartext HTTP.
    let response = if url.scheme() == "https" {
        let name = rustls::pki_types::ServerName::try_from(host)?;
        let tls = ts_tls_util::connect(name, tcp).await?;
        ts_http_util::http1::connect(tls)
            .await?
            .send(request)
            .await?
    } else {
        ts_http_util::http1::connect(tcp)
            .await?
            .send(request)
            .await?
    };
    let stream = ts_http_util::do_upgrade(response)
        .await
        .map_err(std::io::Error::other)?;
    DefaultClient::handshake(stream, keys)
        .await
        .context("DERP handshake")
}

async fn run(
    url: Url,
    private: Value32,
    mut outgoing: mpsc::Receiver<RelayPacket>,
    incoming: mpsc::Sender<RelayPacket>,
    ready: watch::Sender<bool>,
) {
    let keys = NodeKeyPair::from(NodePrivateKey::from(private.0));
    let mut backoff = Duration::from_secs(1);
    loop {
        let connection = time::timeout(IO_TIMEOUT, connect(&url, &keys)).await;
        match connection {
            Ok(Ok(client)) => {
                let started = time::Instant::now();
                tracing::info!(%url, "DERP connected");
                ready.send_replace(true);
                if let Err(error) = forward(&client, &mut outgoing, &incoming).await {
                    tracing::warn!(%error, %url, "DERP connection ended");
                }
                ready.send_replace(false);
                // Old frames can be stale by the time the stream reconnects.
                while outgoing.try_recv().is_ok() {}
                if started.elapsed() > Duration::from_secs(30) {
                    backoff = Duration::from_secs(1);
                }
            }
            Ok(Err(error)) => tracing::warn!(%error, %url, "DERP connection failed"),
            Err(_) => tracing::warn!(%url, "DERP connection timed out"),
        }
        time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(15));
    }
}

async fn forward(
    client: &DefaultClient,
    outgoing: &mut mpsc::Receiver<RelayPacket>,
    incoming: &mpsc::Sender<RelayPacket>,
) -> Result<()> {
    // Separate futures keep a blocked write from stalling inbound traffic.
    let write = async {
        while let Some(packet) = outgoing.recv().await {
            time::timeout(
                IO_TIMEOUT,
                client.send_one(packet.peer.0.into(), &packet.ciphertext),
            )
            .await??;
        }
        Ok(())
    };
    let read = async {
        loop {
            let (sender, packet) = client.recv_one().await?;
            let ciphertext: &[u8] = packet.as_ref();
            if (32..=MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                let _ = incoming.try_send(RelayPacket {
                    peer: Value32(sender.into()),
                    ciphertext: ciphertext.to_vec(),
                });
            }
        }
    };
    tokio::select! {
        result = write => result,
        result = read => result,
    }
}
