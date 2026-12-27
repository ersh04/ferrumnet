# FerrumNet

FerrumNet is an open-source IPv4 virtual network for games, local services, and connectivity between computers. It includes a coordinator and a command-line client written in Rust. The coordinator authenticates members and helps devices find one another. Clients connect directly over UDP and encrypt traffic with [BoringTun](https://github.com/cloudflare/boringtun). If the direct path becomes unavailable, clients fall back to standard [DERP](https://github.com/tailscale/tailscale/tree/main/derp) and switch back when UDP recovers.

## Build

You need Rust 1.94.1 or later and a system C/C++ toolchain. On Windows, use the MSVC Rust toolchain and install the Desktop development with C++ workload in Visual Studio Build Tools. On macOS, install the Xcode Command Line Tools.

**Linux and macOS**

```sh
./scripts/build-server.sh
./scripts/build-client.sh
```

**Windows (PowerShell)**

```powershell
.\scripts\build-server.ps1
.\scripts\build-client.ps1
```

Each script builds the selected component in release mode using `Cargo.lock`. The scripts forward additional arguments, such as `--offline`, to Cargo. To build both components with a single command, run `cargo build --release --locked --bins`.

A build for the current platform places `ferrumnet` and `ferrumnet-server` in `target/release`. On Windows, the binaries have the `.exe` extension. The coordinator runs as a regular user. The client needs permission to create a TUN interface.

## Quick start

This example runs the coordinator on Linux at `https://coord.example.com`. Replace that domain with your own. Set up the coordinator, then create a separate configuration on each client computer.

### 1. Set up the coordinator

```sh
mkdir -p config
umask 077
cp server.example.toml config/server.toml
```

Choose an RFC 1918 subnet that is available on every member's computer. This example uses `172.30.240.0/24`. Each coordinator instance serves one network. To run another network, start a separate instance with its own configuration file, ports, and subnet.

Point the coordinator's DNS name to your server. A reverse proxy handles HTTPS, and the coordinator listens on a separate UDP port for endpoint discovery.

| Port | Purpose |
| --- | --- |
| TCP 443 | Public coordinator HTTPS API and, when enabled, HTTPS for a separate DERP domain |
| TCP 80 | Certificate issuance and HTTPS redirects with the standard Caddy setup |
| UDP 3478 | Discovery of clients' public IPv4 addresses and ports |
| TCP 8080 | Internal coordinator HTTP on `127.0.0.1` |
| TCP 3340 | Internal HTTP for the optional DERP relay on `127.0.0.1` |

If NAT port forwarding exposes a different public UDP port, set `rendezvous_public_port` to that number. Forward UDP traffic directly to the coordinator. You can use `http://127.0.0.1:8080` to test a client on the coordinator host. Use HTTPS for connections from other computers.

This Caddyfile publishes the health check and synchronization API while keeping the DERP admission endpoint internal. [Caddy documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

```caddyfile
coord.example.com {
    @public path /health /v1/sync
    handle @public {
        reverse_proxy 127.0.0.1:8080
    }

    handle {
        respond 404
    }
}
```

### 2. Enroll the clients

Run the following command on the first computer. The name appears in the logs. The network administrator assigns a unique address to each device.

```sh
mkdir -p config
./target/release/ferrumnet init --coordinator https://coord.example.com --name alice --address 172.30.240.2 --config config/alice.toml
```

On the second computer, create a separate configuration with the name `bob` and address `172.30.240.3`. On Windows, use `.\target\release\ferrumnet.exe` and create the `config` directory in PowerShell.

Each `init` invocation saves two private keys and a token in the local configuration file. It prints a `[[members]]` block containing the public keys, address, and token. Send the administrator **only the printed block** over a secure channel. The administrator appends it to the server's TOML file. Keep both configuration files outside Git and restrict access to them. Use a separate client configuration for each device. On Unix, `init` creates it with `0600` permissions. On Windows, store it in a profile directory accessible to the owner and administrators.

Start the coordinator, then check its HTTPS endpoint from another terminal.

```sh
./target/release/ferrumnet-server --config config/server.toml
```

```sh
curl -fsS https://coord.example.com/health
```

The coordinator reads its configuration at startup. To add or revoke a member, update the membership blocks and restart the coordinator. The other clients pick up the changes at their next successful synchronization. If a client configuration is compromised, remove its membership block and enroll the device with new keys and a new token.

### 3. Connect and test the network

On Linux, the client requires `/dev/net/tun`. On macOS, it creates a system `utun` interface. Start the client on each computer using that device's configuration file.

```sh
sudo ./target/release/ferrumnet up --config config/alice.toml
```

The Windows x64 MSVC build includes the Wintun driver. Open PowerShell as an administrator to start the client.

```powershell
.\target\release\ferrumnet.exe up --config config\alice.toml
```

From Alice's computer, check connectivity to Bob.

```sh
ping 172.30.240.3
```

For a game, connect to `172.30.240.3` on the game's port. For a local service, use the same IP address with the service's port. If the receiving computer blocks inbound connections, allow the relevant port from the FerrumNet subnet in its firewall. Allow ICMP Echo requests if you use `ping` to test connectivity. Press Ctrl+C to stop the client and close the TUN interface.

## DERP

DERP runs separately from the coordinator. FerrumNet connects over HTTPS to the standard `derper` server configured by the administrator. Each FerrumNet instance uses one relay address shared by all members.

Add the following setting near the top of `config/server.toml`, before the `[[members]]` blocks.

```toml
derp_url = "https://derp.example.com"
```

Point `derp.example.com` to the server in DNS and add a second site to the Caddyfile. The reverse proxy preserves the HTTP/1.1 upgrade on `/derp`.

```caddyfile
derp.example.com {
    handle /derp {
        reverse_proxy 127.0.0.1:3340 {
            transport http {
                versions 1.1
            }
        }
    }

    handle {
        respond 404
    }
}
```

Build the official DERP server with a current Go toolchain and run it alongside the coordinator. The command uses the version tested with FerrumNet. [derper documentation](https://github.com/tailscale/tailscale/tree/main/cmd/derper)

```sh
go install tailscale.com/cmd/derper@v1.106.8
derper -a 127.0.0.1:3340 -c config/derper.json -hostname derp.example.com \
  -http-port -1 -stun=false \
  -verify-client-url=http://127.0.0.1:8080/internal/derp/verify \
  -verify-client-url-fail-open=false
```

Use the full path to `derper` if the Go binary directory is outside your `PATH`. The `-stun=false` flag keeps UDP port 3478 available for the coordinator. DERP checks each device's dedicated public key through FerrumNet's internal API. The relay rejects new connections while the coordinator is unavailable. To end existing relay sessions immediately, stop or restart `derper`.

To disable DERP for the network, remove or comment out `derp_url` and restart the coordinator. Clients close their relay sessions when they receive the updated configuration. If a client loses contact with the coordinator, it suspends traffic after the last network map's 20-second lease expires.

## Using FerrumNet with other VPNs

FerrumNet installs a route for its own subnet and preserves the system's default route and DNS settings. Before creating the interface, the client checks for overlap with active interfaces and existing routes. If another VPN uses the same subnet, the administrator must choose an available one. Default routes, including a split default made up of two `/1` routes, can coexist with the FerrumNet subnet route.

If another VPN or a firewall blocks direct UDP but allows outbound HTTPS, traffic can use DERP. The peer becomes unreachable if the policy blocks both paths. Route checks run at client startup. Restart the client after another VPN changes the routes to check for overlap again.

To use a fixed local UDP port, set `udp_bind` in the client TOML file. Use `advertise` to publish a manually forwarded IPv4 address and port.

```toml
udp_bind = "0.0.0.0:41641"
advertise = ["198.51.100.15:41641"]
```

Replace the example address with your own. By default, the client picks an available UDP port and advertises its local interface addresses. At least one of the agreed paths must allow inbound UDP to reach the selected socket for a direct connection to work.

## How FerrumNet works

```text
                HTTPS + UDP discovery
Client A  ─────────────────────────────  Coordinator
Client B  ─────────────────────────────  Coordinator

Client A  ═══════ encrypted UDP ═══════  Client B
Client A  ═ encrypted ═ DERP ═ encrypted ═ Client B
```

1. The client authenticates over HTTPS and receives its assigned address, the active peer list, and the DERP policy. The coordinator issues a one-time discovery ticket. The client sends it from the same UDP socket it uses for peer traffic. The coordinator shares the observed UDP endpoint and the client's advertised local addresses with the other peers.
2. Clients test candidate endpoints with authenticated UDP probes. Each response must come from the endpoint being tested and include the random value from the original probe. Clients keep probing while using the relay so they can return to UDP when it works again.
3. The client reads IP packets from the TUN interface, selects a peer by destination address, and passes the packets to BoringTun for encryption. An available direct path takes priority. If the client has no verified UDP path and the administrator enabled the relay, DERP forwards the encrypted WireGuard packets.
4. After decryption, the client checks that the source IP matches the sending peer's assigned address and that the destination matches the local address before writing the packet to TUN. Each peer can send traffic only from its assigned IP.

The coordinator is trusted to authenticate devices, assign addresses, and associate public keys with devices. Private keys stay on the clients. DERP sees relay connection keys and forwarding metadata. WireGuard encrypts packet contents between the clients.

| Module | Responsibility |
| --- | --- |
| [src/config.rs](src/config.rs) | Read and validate TOML configuration and generate client identities |
| [src/protocol.rs](src/protocol.rs) | Define message formats and authenticate UDP probes |
| [src/coordinator.rs](src/coordinator.rs) | Manage membership, observe endpoints, and authorize DERP connections |
| [src/client/control.rs](src/client/control.rs) | Synchronize over HTTPS and check for route conflicts |
| [src/client/peer.rs](src/client/peer.rs) | Track peer state, select a path, and manage BoringTun |
| [src/client/relay.rs](src/client/relay.rs) | Manage the DERP session, bounded queues, and reconnections |
| [src/client/mod.rs](src/client/mod.rs) | Move packets between TUN, direct UDP, and DERP |

This release supports IPv4 unicast. For games that rely on broadcast or multicast discovery, enter the server's IP address manually. Log entries marked `Some(Direct(...))` or `Some(Derp)` show the path selected for a peer. `None` means the client is still looking for a working path. For detailed logs, start the client with `RUST_LOG=ferrumnet=debug,info`.

## Tests and license

```sh
cargo fmt --all -- --check
cargo test --locked --all-targets
```

GitHub Actions builds the project and runs tests on Linux, macOS, and Windows. The build, path selection tests, and DERP policy tests run without TUN privileges.

FerrumNet is distributed under the [MIT license](LICENSE).
