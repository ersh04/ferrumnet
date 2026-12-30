<p align="center">
  <img src="assets/ferrumnet-logo.png" alt="FerrumNet logo" width="176">
</p>

# FerrumNet

FerrumNet is an open-source IPv4 virtual network for games, local services, and connectivity between computers. It includes a coordinator and a command-line client written in Rust. The coordinator enrolls devices from room invitations, assigns IP addresses, and helps members of shared rooms find one another. Clients connect directly over UDP and encrypt traffic with WireGuard through [BoringTun](https://github.com/cloudflare/boringtun) by default. A coordinator can also require the FerrumNet XChaCha20-Poly1305 transport. If the direct path becomes unavailable, clients fall back to standard [DERP](https://github.com/tailscale/tailscale/tree/main/derp) and switch back when UDP recovers.

## Build

Download prebuilt binaries from **Artifacts** at the bottom of a successful
[Build and test workflow run](https://github.com/ersh04/ferrumnet/actions/workflows/ci.yml).
GitHub Actions builds for Linux x64, Windows x64, and both Apple silicon and
Intel Macs. Each archive contains the CLI client, the coordinator, the desktop
client, and the example coordinator configuration. The workflow runs on pushes
and pull requests and can also be started manually.

### Build from source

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

## Desktop client

The FerrumNet desktop client runs on Windows, macOS, and Linux.

**Linux**

```sh
./scripts/build-ui.sh
sudo setcap cap_net_admin+ep ./target/release/ferrumnet-ui
./target/release/ferrumnet-ui
```

Set the capability again after rebuilding the binary. Launching from your desktop session gives the GUI access to that session's tray and credential store.

**macOS**

```sh
./scripts/build-ui.sh
sudo ./target/release/ferrumnet-ui
```

**Windows (PowerShell)**

```powershell
.\scripts\build-ui.ps1
.\target\release\ferrumnet-ui.exe
```

On Windows, the app requests administrator privileges through UAC when it starts.

Enter the **server address**, **network name**, and **network password**, then select **Connect**. A hostname such as `coord.example.com` uses HTTPS automatically. The client creates a device identity, joins the network, receives an IPv4 address, and starts the tunnel. It reuses that identity when connecting to the same server and network again. Client profiles contain device credentials. The desktop app can save the room password in the operating system credential store.

To start a new room, select **Create a network**, fill in the same three fields with the new name and password, and select **Create and connect**. Open **Server creation token** if the coordinator requires a token for the new device. The client enrolls your device as the owner and opens the tunnel as soon as the room is ready.

The peer list displays reachable addresses and the direct UDP or DERP path. **Disconnect** releases the tunnel and its routes. Launch with `--config <path>` to open the advanced workspace for existing TOML profiles, room management, and invitation codes.

### Saved networks and the system tray

Leave **Remember network and password** selected when you connect. After the first successful connection, **Saved networks** offers a **Connect** button for that room. **Forget** removes the shortcut and its saved password. The network name and server address are stored in `ferrumnet/saved-networks.toml` in the user's configuration directory. Passwords are stored in Windows Credential Manager, macOS Keychain, or a Linux Secret Service provider such as GNOME Keyring or KWallet. On Linux, run the app in a desktop session with access to that service to save passwords.

Closing the window or choosing **Minimize to tray** hides the window while keeping the tunnel running. Open the FerrumNet tray menu to show the window, disconnect the tunnel, or quit the process. On Linux the desktop needs a StatusNotifierItem/AppIndicator host, such as the KDE Plasma system tray or the AppIndicator extension for GNOME. If a tray cannot be registered, the window closes normally.

## Quick start

This example runs the coordinator on Linux at `https://coord.example.com`. Replace that domain with your own. The person setting up the network creates the room with a password. Everyone else can use the desktop app or the `connect` command.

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

This Caddyfile publishes the health check, synchronization, and room APIs while keeping the DERP admission endpoint internal. [Caddy documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

```caddyfile
coord.example.com {
    @public path /health /v1/sync /v1/rooms
    handle @public {
        reverse_proxy 127.0.0.1:8080
    }

    handle {
        respond 404
    }
}
```

By default, the example enables rooms and stores their invitations, device credentials, and assigned IP addresses in `config/rooms.toml`. The coordinator must be able to write to the directory containing this file. Keep the state file and configuration out of Git and restrict access to them.

To let anyone who can reach the coordinator create a password-protected room, set `allow_public_room_creation = true` in the same configuration. This option is off by default. Keep it off if creation should be limited to enrolled profiles and people with the server creation token.

For a new server using token-based creation, generate the token on the coordinator before starting it.

```sh
umask 077
./target/release/ferrumnet-server room-key > config/room-creation.key
```

Set `room_creation_token` to the generated value near the top of `config/server.toml`. Room creation tokens can use the 43-character Base64URL output of `ferrumnet-server room-key` or the 64-character hexadecimal output of `openssl rand -hex 32`. The desktop field and `--creation-token-file` accept both formats. An unenrolled device needs this token when self-service creation is off. An enrolled device can create rooms using its existing profile. The quick desktop workflow creates a separate profile for each network, so use the token when creating another network on a restricted server, or use the advanced workspace with an enrolled profile.

Start the coordinator, then check its HTTPS endpoint from another terminal.

```sh
./target/release/ferrumnet-server --config config/server.toml
```

```sh
curl -fsS https://coord.example.com/health
```

### 2. Create a network

On Alice's computer, open the desktop app and choose **Create a network**. Enter `coord.example.com`, the new name `game-night`, and a password of at least 8 characters and at most 128 bytes. If your server uses token-based creation, paste the contents of `config/room-creation.key` into **Server creation token**. Select **Create and connect**.

The CLI can also create the room and set its password in a single request.

```sh
mkdir -p config
umask 077
./target/release/ferrumnet room create game-night --password --coordinator https://coord.example.com --name alice --config config/alice.toml --creation-token-file config/room-creation.key > config/game-night.invite
```

The command prompts for the password twice with input hidden and prints the invitation code to standard output. In Windows PowerShell, pipe it to `Set-Content -Encoding ascii config/game-night.invite` to save it. Omit `--creation-token-file` if self-service creation is enabled or if the profile is already enrolled. For an enrolled profile, pass its path with `--config`.

For an existing room, use `ferrumnet room password game-night --config config/alice.toml` with its owner's profile. The coordinator stores a salted Argon2id verifier in the room state file. Changing the password controls future password joins. Existing device enrollments and invitations remain valid.

Share only the server address, the room name, and the password with the people who will join. The coordinator enrolls each device automatically and assigns it a unique address from its configured subnet. The desktop app and CLI keep their automatic identities in the `ferrumnet/profiles` subdirectory of the user configuration directory.

#### Invitation-based enrollment

To invite someone using a code, send the invitation file and room name over a secure channel. On Bob's computer, save it as `config/game-night.invite` and run the join command.

```sh
./target/release/ferrumnet room join game-night --coordinator https://coord.example.com --name bob --config config/bob.toml --invite-file config/game-night.invite
```

New room memberships take effect immediately on the server and reach running clients at their next synchronization.

### Manage room membership

```sh
./target/release/ferrumnet room list --config config/alice.toml
./target/release/ferrumnet room leave game-night --config config/alice.toml
```

Each device keeps its address when joining or leaving rooms. Devices can join multiple rooms with the same configuration. A peer appears in a client's network map only when they share at least one room. Room names are case-sensitive and can contain up to 64 bytes. The coordinator supports up to 256 named rooms.

When a device reports a usable MAC address, the coordinator creates a permanent reservation for its room and saved device identity. Leaving and rejoining that room keeps its IP, including across coordinator restarts. Other rooms have their own reservations. FerrumNet sends a room-scoped identifier derived from the MAC address. The original profile keeps its reserved IP. If another profile has valid room credentials and reports the same MAC, it joins with its own IP. Keep a backup of the original profile if you need to reinstall the client or move the configuration directory. If no usable MAC address is available, the saved profile still retains its assigned IP. Keep the coordinator's room state file to retain reservations.

Existing `[[members]]` entries continue to work in the reserved `default` room, and those devices can join named rooms. The original `ferrumnet init --address …` workflow remains available for manual enrollment. Administrators can remove manual members in `server.toml` and restart the coordinator. Keep the room state file when upgrading or restarting the server so that automatic enrollments and their IP addresses persist.

### 3. Connect and test the network

Use the desktop app or run the CLI with the server and network name. The CLI asks for the password without echoing it and starts the tunnel as soon as the coordinator accepts the device.

```sh
sudo ./target/release/ferrumnet connect coord.example.com game-night
```

On Linux, the client requires `/dev/net/tun`. On macOS, it creates a system `utun` interface.

On Windows, the x64 MSVC build includes the Wintun driver. The `connect` and `up` commands request administrator privileges through UAC when needed. The elevated client runs in a separate console.

```powershell
.\target\release\ferrumnet.exe connect coord.example.com game-night
```

To use an existing profile, for example the room owner's profile, run `sudo ./target/release/ferrumnet up --config config/alice.toml`. On Windows, run `.\target\release\ferrumnet.exe up --config config\alice.toml` from PowerShell.

From Alice's computer, check connectivity to Bob using the IPv4 address shown for Bob in the peer list or the client logs.

```sh
ping <bob-ip-address>
```

For a game, connect to the hosting peer's FerrumNet address on the game's port. For a local service, use the same IP address with the service's port. If the receiving computer blocks inbound connections, allow the relevant port from the FerrumNet subnet in its firewall. Allow ICMP Echo requests if you use `ping` to test connectivity. Press Ctrl+C to stop the client and close the TUN interface.

## Choose a peer encryption mode

WireGuard is the default. Set the same mode on the coordinator and every
client when switching a network to XChaCha20-Poly1305.

```sh
./target/release/ferrumnet-server --config config/server.toml --encryption xchacha20-poly1305
sudo ./target/release/ferrumnet connect coord.example.com game-night --encryption xchacha20-poly1305
```

With a saved TOML device profile, pass the flag to `up` instead.

```sh
sudo ./target/release/ferrumnet up --config config/alice.toml --encryption xchacha20-poly1305
```

In FerrumNet Desktop, set the **Encryption** slider before connecting. You
can also preselect the mode with `ferrumnet-ui --encryption xchacha20-poly1305`.
Saved networks remember their selected mode. On Windows, use the corresponding
`.exe` binaries and approve the UAC prompt if it appears.

Use `--encryption wireguard` or omit the flag to select WireGuard. A client
with a different mode is rejected before the tunnel opens. To switch a
running network, restart the coordinator and reconnect the clients with
the new mode. Existing rooms and device profiles can be reused.

Both modes support direct UDP and the optional DERP relay. In XChaCha20-Poly1305
mode, the coordinator distributes session public keys to authorized peers.
Clients derive directional keys using their device keys and ephemeral
X25519 keys, then encrypt and authenticate packets with
[RustCrypto XChaCha20-Poly1305](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/).
XChaCha20-Poly1305 mode requires FerrumNet clients and changes the peer wire
format.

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

On Windows, FerrumNet creates a dedicated Wintun adapter and installs host routes only for visible peers. It removes its routes when peers leave or the client disconnects. The system default route, DNS configuration, and routes belonging to other interfaces stay in place.

If the coordinator's subnet is already routed by another Windows interface, FerrumNet chooses an available local range. The coordinator and other peers retain their assigned IP addresses. Connect to peers using the **Address** column in the desktop app or the addresses printed by the CLI on that Windows device. When Windows acquires a conflicting route during a session, FerrumNet checks the routing table again and can move to another local range. Reconnect any applications that were using the previous addresses.

On Linux and macOS, FerrumNet uses its assigned subnet and checks it against existing network routes before opening TUN. Choose a free coordinator subnet if the routes overlap.

The HTTPS coordinator uses the operating system's proxy settings where supported. Direct peer traffic uses UDP, and DERP requires a reachable relay. If another VPN manages firewall rules or blocks access to these endpoints, follow that VPN's network policy. A `contact coordinator` error during startup occurs before the TUN interface is created.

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

1. The client authenticates over HTTPS and receives its assigned address, the active peers in its rooms, and the DERP policy. The coordinator issues a one-time discovery ticket. The client sends it from the same UDP socket it uses for peer traffic. The coordinator shares the observed UDP endpoint and the client's advertised local addresses with the other peers.
2. Clients test candidate endpoints with authenticated UDP probes. Each response must come from the endpoint being tested and include the random value from the original probe. Clients keep probing while using the relay so they can return to UDP when it works again.
3. The client reads IP packets from the TUN interface, selects a peer by destination address, and encrypts the packets with the configured transport. An available direct path takes priority. If the client has no verified UDP path and the administrator enabled the relay, DERP forwards the encrypted peer packets.
4. After decryption, the client checks that the source IP matches the sending peer's assigned address and that the destination matches the local address before writing the packet to TUN. Each peer can send traffic only from its assigned IP.

The coordinator is trusted to authenticate devices, assign addresses, and associate public keys with devices. Private keys stay on the clients. DERP sees relay connection keys and forwarding metadata. The selected peer transport encrypts packet contents between the clients.

| Module | Responsibility |
| --- | --- |
| [src/config.rs](src/config.rs) | Read and validate TOML configuration and generate client identities |
| [src/protocol.rs](src/protocol.rs) | Define message formats and authenticate UDP probes |
| [src/coordinator.rs](src/coordinator.rs) | Synchronize clients, observe endpoints, and authorize DERP connections |
| [src/coordinator/rooms.rs](src/coordinator/rooms.rs) | Persist rooms and device records, assign addresses, and filter peers by room |
| [src/client/control.rs](src/client/control.rs) | Synchronize over HTTPS and check for route conflicts |
| [src/client/peer.rs](src/client/peer.rs) | Track peer state, select a path, and manage BoringTun |
| [src/client/relay.rs](src/client/relay.rs) | Manage the DERP session, bounded queues, and reconnections |
| [src/client/quick.rs](src/client/quick.rs) | Enroll and connect with a saved per-network identity |
| [src/client/mod.rs](src/client/mod.rs) | Run a client session and move packets between TUN, direct UDP, and DERP |
| [src/client/routing.rs](src/client/routing.rs) | Set up the tunnel interface and translate local Windows addresses |
| [src/client/routing/windows.rs](src/client/routing/windows.rs) | Manage host routes owned by the Windows tunnel |
| [src/bin/ferrumnet-ui.rs](src/bin/ferrumnet-ui.rs) | Display profiles, connection state, rooms, and peers |

This release supports IPv4 unicast. For games that rely on broadcast or multicast discovery, enter the server's IP address manually. Log entries marked `Some(Direct(...))` or `Some(Derp)` show the path selected for a peer. `None` means the client is still looking for a working path. For detailed logs, start the client with `RUST_LOG=ferrumnet=debug,info`.

## Tests and license

```sh
cargo fmt --all -- --check
cargo test --locked --all-targets --features ui
```

GitHub Actions builds the project and runs tests on Linux, macOS, and Windows. The build and tests for room enrollment, path selection, and DERP policy run without TUN privileges.

FerrumNet is distributed under the [MIT license](LICENSE).
