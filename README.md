# tsr: a small Tailscale client in Rust, for Windows

`tsr` joins a Tailscale network (tailnet), run either by tailscale.com or by
a self-hosted [Headscale](https://github.com/juanfont/headscale) server, and
brings up a WireGuard tunnel through a Wintun adapter. It speaks the real Tailscale
protocols, so it talks to stock Tailscale clients on your other machines.

It is a home project, not a replacement for the official client. Read
"Not done yet" before trusting it with anything.

## What works

Tested on 2026-10-20 against Headscale 0.26.1 and an unmodified `tailscaled`
1.84.3 peer:

- Registration with a pre-auth key or an interactive login URL.
- The control channel: `/key`, the `/ts2021` upgrade, the Noise IK handshake,
  HTTP/2 inside it, and the streaming map poll with incremental updates.
- Disco ping/pong to find a direct UDP path, in both directions, plus
  call-me-maybe through DERP to ask far-away peers to ping back.
- DERP relays: picks the nearest region, reports it to control, and relays
  traffic for peers it can't reach directly. Tested relay-only (`--derp-only`)
  with ping and HTTP both ways.
- WireGuard (via boringtun) to every peer, routed by AllowedIPs.
- Exit nodes with local network access, and accepting subnet routes (tested
  on Linux against a `tailscaled` 1.84.3 exit node; see "Exit nodes" below).
- ICMP and TCP both ways: OS `ping` from us to the peer, `tailscale ping`
  from the peer to us, and an HTTP request from the peer to a server behind
  our tunnel.
- On Windows 11 it signs in to tailscale.com, creates the Wintun adapter
  and shows as Connected in the admin console.

Added since, covered by tests (including two engines talking WireGuard on
localhost) but not yet tried against a real tailnet:

- STUN: every 25 seconds tsr asks up to three STUN servers from the DERP map
  (home region first) what public `ip:port` they see, and advertises that
  next to its LAN addresses. When either set changes (new public address,
  Wi-Fi to Ethernet, a new DHCP lease) it reports the new list to control,
  so peers behind other NATs can punch a direct path instead of using DERP.
- The tailnet ACLs (packet filter) on traffic coming in from peers. A new
  connection, UDP datagram or ping is only let in if an ACL allows it;
  replies to our own traffic always are. Until control sends a filter,
  everything is allowed. A peer can also only send from its own addresses
  (its AllowedIPs), so it can't pose as another peer to get past the ACLs.

## Running it on Windows

1. Get an auth key. For tailscale.com, generate one in the admin console under
   Settings, then Keys, and use `--login-server https://controlplane.tailscale.com`.
   For Headscale, run `headscale users create home` and
   `headscale preauthkeys create --user 1 --reusable --expiration 24h`.
2. Download `tsr.exe` from the
   [releases page](https://github.com/partham20/rustnet/releases/latest).
   Release builds carry the Wintun driver DLL inside and write `wintun.dll`
   next to the exe on first run. For your own builds, put `wintun.dll` (amd64,
   from <https://www.wintun.net>) next to `tsr.exe`, or set `TSR_WINTUN_DLL` to
   its path when building to embed it.
3. If the official Tailscale app is installed, stop its service first, in an
   Administrator terminal: `Stop-Service Tailscale`. Exiting the tray icon
   isn't enough: the service keeps routing every 100.x address to its own
   adapter. `Start-Service Tailscale` brings it back.
4. In an **Administrator** terminal:

   ```
   tsr.exe up --login-server http://headscale.lan:8080 --auth-key <key>
   ```

   Keys are kept in `tsr.state.json` in the current folder (use `--state` to
   move it), so later runs don't need `--auth-key` and keep the same device
   name. Leave the key out to get a login URL instead.
5. From another terminal, `ping 100.x.y.z` for any peer.

Or use `scripts/start-tsr.ps1` (also attached to each release). Put it next to
`tsr.exe`, then right-click it and choose "Run with PowerShell". It asks for
admin rights, pauses the official Tailscale service while tsr runs, and starts
that service again when tsr exits.

### Exit nodes and your local network

To send your internet traffic through another machine on your tailnet (for
example a Linux box at home running `tailscale up --advertise-exit-node`,
approved as an exit node in the admin console), while still reaching
everything on the network you're sitting on:

```
tsr.exe up --login-server https://controlplane.tailscale.com --exit-node homebox --exit-node-allow-lan-access
```

- `--exit-node` takes the peer's tailnet IP (`100.x.y.z`) or its name. If that
  peer isn't online as an approved exit node, tsr logs a warning and internet
  traffic goes direct.
- `--exit-node-allow-lan-access` keeps the local network off the exit node:
  all private and link-local addresses (`10/8`, `172.16/12`, `192.168/16`,
  `169.254/16`), so the router, printers, NAS and other PCs stay reachable
  directly. Without it, those go through the exit node too, apart from the
  subnet your PC is directly on, which Windows always keeps local.
  Multicast and broadcast (mDNS, SSDP, DHCP) never go to the exit node.
- `--accept-routes` uses subnet routes that other machines advertise (e.g.
  `tailscale up --advertise-routes 192.168.1.0/24` at home), so you can reach
  that LAN from elsewhere. A route that overlaps the LAN you're on is skipped,
  so being at home doesn't pull home traffic through the tunnel.

tsr keeps its own connections (control, DERP, WireGuard) on the physical
network adapter, so they don't loop into the tunnel, and follows that adapter
if it changes (Wi-Fi to Ethernet). Only IPv4 goes through the exit node; IPv6
traffic still goes out directly. Ctrl+C removes the routes again (they also go
away with the adapter if tsr is killed).

`start-tsr.ps1` takes the same options as `-ExitNode <name> -AllowLan
-AcceptRoutes`, also together with `-Install`.

### Running in the background

To have tsr start with Windows and run with no window, put `start-tsr.ps1`
next to `tsr.exe` and run, from any PowerShell window:

```
powershell -ExecutionPolicy Bypass -File .\start-tsr.ps1 -Install
```

It asks for admin rights once, then:

- copies `tsr.exe` and the script to `C:\Program Files\tsr`;
- keeps the keys and the log in `C:\ProgramData\tsr`, readable only by
  Administrators and SYSTEM (it reuses `tsr.state.json` from the old folder,
  so the PC keeps its tailnet name and address; otherwise it logs in first,
  with `-AuthKey` or a login URL);
- turns off the official Tailscale service, so it doesn't fight tsr for routes;
- adds a firewall rule for tsr's UDP traffic;
- creates a scheduled task, `tsr`, that runs as SYSTEM at boot and restarts tsr
  if it exits.

Then:

- `start-tsr.ps1 -Status` shows whether it's running and the last log lines.
  The full log is `C:\ProgramData\tsr\tsr.log`; at 10 MB it moves to `tsr.log.1`.
- `start-tsr.ps1 -Install` again, with a newer `tsr.exe` next to the script,
  updates it.
- `start-tsr.ps1 -Uninstall` removes the task, the program folder and the
  firewall rule, and turns the official Tailscale service back on. The keys
  stay in `C:\ProgramData\tsr` until you delete that folder.

For Headscale, add `-LoginServer http://headscale.lan:8080` to `-Install`.

Underneath, the script uses two things in `tsr.exe`: `tsr login`, which
registers and exits without bringing the tunnel up, and `--log-file <path>`,
which sends logs to a file instead of the console.

Useful flags:

- `--no-tun --ping 100.64.0.4` exercises the whole path without creating an
  adapter, so no admin rights or wintun.dll are needed.
- `RUST_LOG=debug` turns on detailed logs.
- `TSR_CA_FILE=ca.pem` trusts an extra CA, for a Headscale server with a
  certificate from your own home CA.
- If UDP 41641 is taken (for example by the official Tailscale app), a random
  port is used instead. Quit the official app anyway: both claim 100.x routes.

On the very first run, the first packets to a peer can take up to 20 seconds
while the control server tells it about us. Later runs reuse the same keys
and connect at once. Round trips on a LAN are around 1 ms.

## Building

```
cargo build --release -p tsr                                  # native
cargo build --release -p tsr --target x86_64-pc-windows-gnu   # from Linux, needs mingw-w64
cargo test --workspace
```

Every pull request runs the same tests, plus `cargo fmt --check` and
`cargo clippy`, on Linux and Windows (`.github/workflows/ci.yml`).

On Windows with MSVC, a plain `cargo build --release` works.

## Layout

| Crate | What it does |
|---|---|
| `crates/tsr-control` | Keys (`mkey:`, `nodekey:`, `discokey:`), the Noise handshake and record layer (`noise.rs`), the `/ts2021` dial (`dial.rs`), the JSON wire types (`tailcfg.rs`), and register/map over HTTP/2 (`client.rs`). |
| `crates/tsr-net` | The WireGuard engine (`engine.rs`), disco (`disco.rs`), the DERP client (`derp.rs`), STUN (`stun.rs`), the packet filter (`filter.rs`), and the TUN device: Wintun on Windows, `/dev/net/tun` on Linux for development. |
| `crates/tsr` | The `tsr up` command: state file, login flow, netmap bookkeeping, reconnects. |

How a packet travels: the OS writes an IP packet to the adapter. The engine
picks the peer whose AllowedIPs match the destination, encrypts it with that
peer's boringtun session, and sends it over UDP to the path that disco
confirmed, or through the peer's home DERP region until there is one.
Incoming UDP and DERP traffic is either disco (magic `TS💬`) or WireGuard.
WireGuard packets are decrypted and written back to the adapter.

### Protocol notes worth knowing

- Tailscale's Noise record nonces use a **big-endian** counter, unlike standard
  Noise. That is why `noise.rs` is hand-written instead of using a crate.
- Headscale only stores a node's disco key and endpoints from a non-streaming
  `MapRequest` with `OmitPeers: true`. Without that request, peers never learn
  how to reach you. `start_map` sends it before opening the stream.
- A real Tailscale peer drops WireGuard packets from an `ip:port` until a disco
  ping from that address has tied it to our node key.
- When a peer sees our disco key change, it throws away its WireGuard session
  with us. That is why `tsr` keeps the disco key in its state file.

## Not done yet (roadmap)

Roughly in order of usefulness for a home network:

1. **A real Windows service** instead of a scheduled task, plus encrypting
   the keys (plaintext JSON today, protected only by folder permissions).
2. **MagicDNS**, so names like `nas.home.arpa` work.
3. IPv6 underlay sockets (and STUN over IPv6), zstd map compression, key
   expiry and re-login.
4. IPv6 through exit nodes, and acting as an exit node or subnet router.
