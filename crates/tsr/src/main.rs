//! `tsr`: a minimal Tailscale client.
//!
//! ```text
//! tsr up --login-server http://headscale.lan:8080 --auth-key <key>
//! tsr login --login-server https://controlplane.tailscale.com   # register, then exit
//! ```

mod logfile;
mod routes;
mod state;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use ipnet::{IpNet, Ipv4Net};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tsr_control::client::ControlClient;
use tsr_control::tailcfg::{
    DerpMap, FilterRule, Hostinfo, MapRequest, MapResponse, NetInfo, Node, NodeId, RegisterRequest,
    RegisterResponseAuth,
};
use tsr_control::{bypass, CAPABILITY_VERSION};
use tsr_net::engine::{EngineHandle, Options, PeerConfig};
use tsr_net::{packet, tun};
use url::Url;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Append logs to this file instead of printing them (for running in the background).
    /// At 10 MB it is renamed to <file>.1 and a new one is started.
    #[arg(long, global = true)]
    log_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Log in (if needed), bring the tunnel up, and stay connected.
    Up(UpArgs),
    /// Register this machine (if needed) and exit, without bringing the tunnel up.
    Login(LoginArgs),
}

#[derive(clap::Args)]
struct LoginArgs {
    /// Control server URL, e.g. http://headscale.lan:8080
    #[arg(long)]
    login_server: Url,
    /// Pre-auth key. Without one, a login URL is printed to open in a browser.
    #[arg(long, env = "TSR_AUTH_KEY")]
    auth_key: Option<String>,
    /// Where machine and node keys are kept.
    #[arg(long, default_value = "tsr.state.json")]
    state: PathBuf,
    /// Name shown in the tailnet. Defaults to this computer's name.
    #[arg(long)]
    hostname: Option<String>,
}

#[derive(clap::Args)]
struct UpArgs {
    #[command(flatten)]
    login: LoginArgs,
    /// UDP port for WireGuard and disco. Falls back to a random port if taken.
    #[arg(long, default_value_t = 41641)]
    port: u16,
    /// Name of the virtual network adapter.
    #[arg(long, default_value = "tsr0")]
    tun_name: String,
    /// Don't create a network adapter (useful with --ping, or without admin rights).
    #[arg(long)]
    no_tun: bool,
    /// Send ICMP echo requests through the tunnel to this tailnet IP and print replies.
    #[arg(long)]
    ping: Option<Ipv4Addr>,
    /// Send internet traffic through this peer (its tailnet IP or name).
    /// The peer must be an approved exit node.
    #[arg(long, value_name = "IP|NAME")]
    exit_node: Option<String>,
    /// With --exit-node, keep the local network (10/8, 172.16/12, 192.168/16,
    /// 169.254/16) off the exit node, so printers, NAS, router etc. stay reachable.
    #[arg(long)]
    exit_node_allow_lan_access: bool,
    /// Use subnet routes that peers advertise (e.g. reach a home LAN through
    /// a subnet router). Routes overlapping this computer's own LAN are skipped.
    #[arg(long)]
    accept_routes: bool,
    /// Relay everything through DERP, never direct UDP (for testing).
    #[arg(long, hide = true)]
    derp_only: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let logs = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "info,h2=warn,boringtun=error".into()),
    );
    match &cli.log_file {
        Some(path) => {
            let file = logfile::LogFile::open(path)
                .with_context(|| format!("opening log file {}", path.display()))?;
            logs.with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .init();
        }
        // Colour codes show up as garbage in older Windows consoles.
        None => logs.with_ansi(cfg!(not(windows))).init(),
    }
    let result = match cli.cmd {
        Cmd::Up(a) => up(a).await,
        Cmd::Login(a) => login(a).await,
    };
    if let Err(e) = &result {
        // Errors otherwise only reach stderr, which nobody sees in the background.
        tracing::error!("{e:#}");
    }
    result
}

fn hostinfo(a: &LoginArgs) -> Hostinfo {
    Hostinfo {
        hostname: a.hostname.clone().unwrap_or_else(default_hostname),
        os: std::env::consts::OS.into(),
        go_arch: std::env::consts::ARCH.into(),
        ipn_version: format!(
            "{}-tsr{}",
            tsr_control::TAILSCALE_VERSION,
            env!("CARGO_PKG_VERSION")
        ),
        ..Default::default()
    }
}

async fn login(a: LoginArgs) -> Result<()> {
    let st = state::State::load_or_create(&a.state)?;
    let mut client = ControlClient::connect(&a.login_server, &st.machine_key).await?;
    register(&mut client, &st, &hostinfo(&a), a.auth_key.clone()).await?;
    println!("Logged in. Keys saved to {}", a.state.display());
    Ok(())
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tsr".into())
        .to_lowercase()
}

/// Endpoints to advertise, as the `ip:port` strings control expects.
fn local_endpoints(port: u16, derp_only: bool) -> Vec<String> {
    if derp_only {
        return Vec::new();
    }
    tsr_net::local_endpoints(port)
        .iter()
        .map(|e| e.to_string())
        .collect()
}

/// Pick the DERP region with the fastest TCP connect, a cheap stand-in for
/// Tailscale's netcheck. Returns 0 if none answer.
async fn select_home_derp(map: &DerpMap) -> i32 {
    let mut probes = tokio::task::JoinSet::new();
    for r in map
        .regions
        .values()
        .filter(|r| !r.avoid && !r.no_measure_no_home)
    {
        let Some(node) = r.nodes.iter().find(|n| !n.stun_only) else {
            continue;
        };
        let Ok(url) = node.url().parse::<Url>() else {
            continue;
        };
        let (Some(host), Some(port)) = (
            url.host_str().map(str::to_string),
            url.port_or_known_default(),
        ) else {
            continue;
        };
        let region = r.region_id;
        probes.spawn(async move {
            let start = Instant::now();
            let conn =
                tokio::time::timeout(Duration::from_secs(3), bypass::tcp_connect(&host, port))
                    .await;
            matches!(conn, Ok(Ok(_))).then(|| (start.elapsed(), region))
        });
    }
    let mut best: Option<(Duration, i32)> = None;
    while let Some(r) = probes.join_next().await {
        if let Ok(Some(found)) = r {
            if best.is_none_or(|b| found.0 < b.0) {
                best = Some(found);
            }
        }
    }
    match best {
        Some((latency, region)) => {
            let code = map
                .regions
                .get(&region.to_string())
                .map(|r| r.region_code.clone())
                .unwrap_or_default();
            tracing::info!(region, %code, ?latency, "home DERP region");
            region
        }
        None => {
            tracing::warn!("no DERP region reachable; only direct connections will work");
            0
        }
    }
}

async fn up(a: UpArgs) -> Result<()> {
    let st = state::State::load_or_create(&a.login.state)?;
    let disco_key = st.disco_key.clone();
    let hostinfo = hostinfo(&a.login);
    let use_exit = a.exit_node.is_some() && !a.no_tun;
    if a.exit_node.is_some() && a.no_tun {
        tracing::warn!("--exit-node needs the network adapter; ignored with --no-tun");
    }
    if use_exit {
        // Before any connection is made, so none of ours ends up in the tunnel.
        pin_to_default_interface(0);
    }

    let mut client = ControlClient::connect(&a.login.login_server, &st.machine_key).await?;
    register(&mut client, &st, &hostinfo, a.login.auth_key.clone()).await?;

    let sock = tsr_net::engine::bind(a.port).await?;
    if use_exit {
        bypass::pin_udp(&sock).context("pinning the UDP socket to the physical interface")?;
    }
    let port = sock.local_addr()?.port();
    let endpoints = local_endpoints(port, a.derp_only);
    tracing::info!(?endpoints, "advertising endpoints");
    let mut map_req = MapRequest {
        version: CAPABILITY_VERSION,
        node_key: st.node_key.node_public(),
        disco_key: disco_key.disco_public(),
        stream: true,
        keep_alive: true,
        hostinfo: hostinfo.clone(),
        endpoints,
        ..Default::default()
    };
    let mut stream = start_map(&mut client, &map_req).await?;
    let first = stream
        .next()
        .await?
        .context("control closed the map stream before the first netmap")?;
    let me = first
        .node
        .clone()
        .context("first netmap has no self node")?;
    let my_v4 = me
        .addresses
        .iter()
        .find_map(|n| match n.addr() {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .context("no IPv4 tailnet address assigned")?;
    tracing::info!("connected as {} with address {my_v4}", me.name);

    let derp_map = first.derp_map.clone().unwrap_or_default();
    let home_derp = select_home_derp(&derp_map).await;
    if home_derp != 0 {
        // Tell control (and so every peer) where to relay to us.
        map_req.hostinfo.net_info = Some(NetInfo {
            preferred_derp: home_derp,
        });
        let update = MapRequest {
            stream: false,
            omit_peers: true,
            keep_alive: false,
            ..map_req.clone()
        };
        let mut s = client.map(&update).await.context("reporting home DERP")?;
        while s.next().await?.is_some() {}
    }

    // With --no-tun, packets go to and from in-process channels instead of the OS.
    let (channels, test_io) = if a.no_tun {
        let (c, inject, received) = tun::detached();
        (c, Some((inject, received)))
    } else {
        let c = tun::create(&tun::TunConfig {
            name: a.tun_name.clone(),
            address: my_v4,
            prefix_len: 10,
            mtu: 1280,
        })?;
        (c, None)
    };

    let tun_index = channels.ifindex;
    let mut os_routes = (!a.no_tun && (use_exit || a.accept_routes))
        .then(|| tun::Routes::new(&a.tun_name, tun_index));
    if use_exit {
        // Follow network changes (Wi-Fi to Ethernet, etc.).
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                pin_to_default_interface(tun_index);
            }
        });
    }

    let opts = Options {
        node_private: st.node_key.0,
        disco_private: disco_key.0,
        derp_map,
        home_derp,
        derp_only: a.derp_only,
    };
    let engine = tsr_net::engine::spawn(opts, sock, channels.from_os, channels.to_os).await?;
    tracing::info!(local = %engine.local_addr, "WireGuard engine listening");

    if let Some(target) = a.ping {
        match test_io {
            Some((inject, received)) => {
                tokio::spawn(pinger(my_v4, target, inject, received));
            }
            None => println!("Tunnel is up: try `ping {target}` from another terminal."),
        }
    }

    let mut netmap = Netmap::default();
    netmap.apply(first);
    let mut current_exit = None;
    apply_netmap(
        &mut netmap,
        &a,
        &engine,
        os_routes.as_mut(),
        &mut current_exit,
    )
    .await?;

    // The engine starts with the LAN endpoints we already reported; later
    // changes (a STUN answer, a new LAN address) are reported as they come.
    let mut endpoints = engine.endpoints.clone();
    endpoints.borrow_and_update();

    loop {
        let next = tokio::select! {
            r = stream.next() => r,
            Ok(()) = endpoints.changed() => {
                map_req.endpoints = endpoint_strings(&endpoints.borrow_and_update());
                if let Err(e) = report_endpoints(&mut client, &map_req).await {
                    // The map stream most likely broke too; reconnecting
                    // reports the new endpoints anyway.
                    tracing::warn!("reporting endpoints: {e:#}");
                }
                continue;
            }
            _ = tokio::signal::ctrl_c() => return shutdown(os_routes),
        };
        match next {
            Ok(Some(m)) => {
                if m.keep_alive
                    && m.node.is_none()
                    && m.peers.is_none()
                    && m.peers_changed.is_empty()
                    && m.peers_removed.is_empty()
                    && m.peers_changed_patch.is_empty()
                    && m.packet_filter.is_none()
                    && m.packet_filters.is_none()
                {
                    continue;
                }
                netmap.apply(m);
                apply_netmap(
                    &mut netmap,
                    &a,
                    &engine,
                    os_routes.as_mut(),
                    &mut current_exit,
                )
                .await?;
                continue;
            }
            Ok(None) => tracing::warn!("map stream ended"),
            Err(e) => tracing::warn!("map stream: {e:#}"),
        }
        // Reconnect, keeping the engine and its sessions.
        (client, stream) = loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = tokio::signal::ctrl_c() => return shutdown(os_routes),
            }
            map_req.endpoints = endpoint_strings(&endpoints.borrow_and_update());
            match reconnect(&a, &st, &map_req).await {
                Ok(c) => break c,
                Err(e) => tracing::warn!("reconnect: {e:#}"),
            }
        };
    }
}

/// Ctrl+C: take our routes out again before exiting.
fn shutdown(routes: Option<tun::Routes>) -> Result<()> {
    tracing::info!("stopping");
    drop(routes);
    Ok(())
}

/// Pin tsr's own sockets to the interface with the real default route.
fn pin_to_default_interface(exclude: u32) {
    match tun::default_interface(exclude) {
        Some(index) => bypass::set_interface(index),
        None => tracing::debug!("no default route found; keeping the previous interface"),
    }
}

/// Push the netmap into the engine and, with --exit-node / --accept-routes,
/// into the OS routing table.
async fn apply_netmap(
    netmap: &mut Netmap,
    a: &UpArgs,
    engine: &EngineHandle,
    os_routes: Option<&mut tun::Routes>,
    current_exit: &mut Option<NodeId>,
) -> Result<()> {
    let exit = a.exit_node.as_deref().and_then(|sel| {
        let found = netmap.exit_node(sel);
        if found.map(|n| n.id) != *current_exit {
            match found {
                Some(n) => tracing::info!(
                    "using exit node {}{}",
                    n.name,
                    if a.exit_node_allow_lan_access {
                        ", local network stays direct"
                    } else {
                        ""
                    }
                ),
                None if current_exit.is_some() => tracing::warn!(
                    "exit node {sel:?} is gone or no longer offers exit; internet traffic goes direct"
                ),
                None => {}
            }
            *current_exit = found.map(|n| n.id);
        }
        found.map(|n| n.id)
    });
    if a.exit_node.is_some() && exit.is_none() {
        // Log once per netmap is too chatty; once at startup is enough.
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "no peer {:?} offering an exit node (is it approved in the admin console?); internet traffic goes direct",
                a.exit_node.as_deref().unwrap_or_default()
            )
        });
    }
    engine
        .set_peers(netmap.peer_configs(exit, a.accept_routes))
        .await?;
    if let Some(rules) = netmap.take_filter_update() {
        engine.set_filter(rules).await?;
    }
    if let Some(r) = os_routes {
        let mut want = BTreeSet::new();
        if a.accept_routes {
            want.extend(netmap.subnet_routes(&routes::local_subnets(&a.tun_name)));
        }
        if exit.is_some() {
            want.extend(routes::exit_routes(a.exit_node_allow_lan_access));
        }
        r.set(&want);
    }
    Ok(())
}

async fn reconnect(
    a: &UpArgs,
    st: &state::State,
    req: &MapRequest,
) -> Result<(ControlClient, tsr_control::client::MapStream)> {
    let mut c = ControlClient::connect(&a.login.login_server, &st.machine_key).await?;
    let stream = start_map(&mut c, req).await?;
    Ok((c, stream))
}

fn endpoint_strings(e: &[std::net::SocketAddr]) -> Vec<String> {
    e.iter().map(|e| e.to_string()).collect()
}

/// Tell control our new endpoints with a non-streaming update, which control
/// passes on to every peer.
async fn report_endpoints(c: &mut ControlClient, req: &MapRequest) -> Result<()> {
    let update = MapRequest {
        stream: false,
        omit_peers: true,
        keep_alive: false,
        ..req.clone()
    };
    let mut s = c.map(&update).await?;
    while s.next().await?.is_some() {}
    tracing::info!(endpoints = ?req.endpoints, "reported endpoints to control");
    Ok(())
}

/// Report our endpoints, disco key and hostinfo, then open the streaming poll.
///
/// Like Tailscale's own client, this sends a non-streaming "endpoint update"
/// first; Headscale only records disco key and endpoints from that kind of
/// request, and peers can't reach us without them.
async fn start_map(
    c: &mut ControlClient,
    req: &MapRequest,
) -> Result<tsr_control::client::MapStream> {
    let update = MapRequest {
        stream: false,
        omit_peers: true,
        keep_alive: false,
        ..req.clone()
    };
    let mut s = c.map(&update).await.context("endpoint update")?;
    while s.next().await?.is_some() {}
    c.map(req).await
}

async fn register(
    client: &mut ControlClient,
    st: &state::State,
    hostinfo: &Hostinfo,
    auth_key: Option<String>,
) -> Result<()> {
    let mut req = RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: st.node_key.node_public(),
        auth: auth_key.map(|k| RegisterResponseAuth { auth_key: k }),
        hostinfo: hostinfo.clone(),
        ..Default::default()
    };
    let resp = client.register(&req).await?;
    if !resp.error.is_empty() {
        bail!("registration failed: {}", resp.error);
    }
    if resp.machine_authorized {
        tracing::info!(user = %resp.login.login_name, "registered");
        return Ok(());
    }
    if resp.auth_url.is_empty() {
        bail!("server neither authorized this machine nor gave a login URL");
    }
    println!("\nTo authenticate, visit:\n\n\t{}\n", resp.auth_url);
    // Also in the log, for when stdout goes nowhere.
    tracing::info!(url = %resp.auth_url, "waiting for login");
    // The follow-up request blocks until the login completes.
    req.followup = resp.auth_url;
    req.auth = None;
    let resp = client.register(&req).await?;
    if !resp.error.is_empty() || !resp.machine_authorized {
        bail!("login did not complete: {}", resp.error);
    }
    tracing::info!(user = %resp.login.login_name, "registered");
    Ok(())
}

/// Our view of the tailnet, updated from full and incremental map responses.
#[derive(Default)]
struct Netmap {
    peers: BTreeMap<NodeId, Node>,
    /// Packet filter chunks by name (a plain PacketFilter is chunk "base").
    filters: BTreeMap<String, Vec<FilterRule>>,
    /// The filter changed since the engine last got it.
    filter_dirty: bool,
}

impl Netmap {
    /// The merged packet filter, if it changed since the last call.
    fn take_filter_update(&mut self) -> Option<Vec<FilterRule>> {
        if !std::mem::take(&mut self.filter_dirty) {
            return None;
        }
        Some(self.filters.values().flatten().cloned().collect())
    }

    fn apply(&mut self, m: MapResponse) {
        if let Some(rules) = m.packet_filter {
            self.filters.clear();
            self.filters.insert("base".into(), rules);
            self.filter_dirty = true;
        }
        if let Some(chunks) = m.packet_filters {
            if chunks.get("*").is_some_and(Option::is_none) {
                self.filters.clear();
            }
            for (name, rules) in chunks {
                match rules {
                    Some(r) => {
                        self.filters.insert(name, r);
                    }
                    None => {
                        self.filters.remove(&name);
                    }
                }
            }
            self.filter_dirty = true;
        }
        if let Some(peers) = m.peers {
            self.peers = peers.into_iter().map(|p| (p.id, p)).collect();
        }
        for p in m.peers_changed {
            self.peers.insert(p.id, p);
        }
        for id in m.peers_removed {
            self.peers.remove(&id);
        }
        for patch in m.peers_changed_patch {
            if let Some(p) = self.peers.get_mut(&patch.node_id) {
                if let Some(e) = patch.endpoints {
                    p.endpoints = e;
                }
                if let Some(k) = patch.key {
                    p.key = k;
                }
                if let Some(k) = patch.disco_key {
                    p.disco_key = k;
                }
                if patch.derp_region != 0 {
                    p.home_derp = patch.derp_region;
                }
                if patch.online.is_some() {
                    p.online = patch.online;
                }
            }
        }
    }

    /// The peer chosen with --exit-node (by tailnet IP, full name or short
    /// name), if it currently offers to be an exit node.
    fn exit_node(&self, sel: &str) -> Option<&Node> {
        let sel = sel.trim_end_matches('.').to_lowercase();
        let ip: Option<IpAddr> = sel.parse().ok();
        self.peers
            .values()
            .filter(|p| !p.expired)
            .find(|p| {
                let name = p.name.trim_end_matches('.').to_lowercase();
                match ip {
                    Some(ip) => p.addresses.iter().any(|a| a.addr() == ip),
                    None => name == sel || name.split('.').next() == Some(sel.as_str()),
                }
            })
            .filter(|p| p.allowed_ips.iter().any(|n| n.prefix_len() == 0))
    }

    /// Subnet routes advertised by peers (not their own addresses, not exit
    /// routes), minus any that overlap this computer's own LAN.
    fn subnet_routes(&self, local: &[Ipv4Net]) -> BTreeSet<Ipv4Net> {
        let mut out = BTreeSet::new();
        for p in self.peers.values().filter(|p| !p.expired) {
            for n in &p.allowed_ips {
                let IpNet::V4(v4) = n else { continue };
                if v4.prefix_len() == 0 || p.addresses.contains(n) {
                    continue;
                }
                if routes::overlaps_local(v4, local) {
                    tracing::debug!(route = %v4, peer = %p.name, "skipping route that overlaps the local network");
                    continue;
                }
                out.insert(v4.trunc());
            }
        }
        out
    }

    /// Engine config. A peer's own addresses always route to it; its subnet
    /// routes only with --accept-routes, and the internet only if it is the
    /// chosen exit node.
    fn peer_configs(&self, exit: Option<NodeId>, accept_routes: bool) -> Vec<PeerConfig> {
        self.peers
            .values()
            .filter(|p| !p.expired)
            .map(|p| PeerConfig {
                name: p.name.clone(),
                node_key: p.key.0,
                disco_key: p.disco_key.0,
                allowed_ips: if p.allowed_ips.is_empty() {
                    p.addresses.clone()
                } else {
                    p.allowed_ips
                        .iter()
                        .filter(|n| {
                            p.addresses.contains(n)
                                || if n.prefix_len() == 0 {
                                    exit == Some(p.id)
                                } else {
                                    accept_routes
                                }
                        })
                        .copied()
                        .collect()
                },
                endpoints: p.endpoints.iter().filter_map(|e| e.parse().ok()).collect(),
                derp_region: p.derp_region(),
            })
            .collect()
    }
}

async fn pinger(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    inject: mpsc::Sender<Vec<u8>>,
    mut received: mpsc::Receiver<Vec<u8>>,
) {
    let id = std::process::id() as u16;
    let mut sent = BTreeMap::new();
    let mut seq: u16 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                seq = seq.wrapping_add(1);
                sent.insert(seq, std::time::Instant::now());
                let _ = inject.send(packet::icmp_echo_request(src, dst, id, seq)).await;
            }
            Some(pkt) = received.recv() => {
                if let Some((from, rid, rseq)) = packet::parse_icmp_echo_reply(&pkt) {
                    if rid == id {
                        let rtt = sent.remove(&rseq).map(|t| t.elapsed());
                        println!("reply from {from}: seq={rseq} time={rtt:?}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(src: &str) -> FilterRule {
        FilterRule {
            src_ips: vec![src.into()],
            ..Default::default()
        }
    }

    fn response(j: &str) -> MapResponse {
        serde_json::from_str(j).unwrap()
    }

    #[test]
    fn packet_filter_chunks_merge_and_clear() {
        let mut n = Netmap::default();
        assert_eq!(n.take_filter_update(), None, "no filter yet");

        n.apply(response(r#"{"PacketFilter": [{"SrcIPs": ["1.1.1.1"]}]}"#));
        assert_eq!(n.take_filter_update(), Some(vec![rule("1.1.1.1")]));
        assert_eq!(n.take_filter_update(), None, "unchanged");

        // A null PacketFilter keeps the old one.
        n.apply(response(r#"{"PacketFilter": null, "Peers": []}"#));
        assert_eq!(n.take_filter_update(), None);

        // Incremental chunks add to "base"; a null chunk removes one.
        n.apply(response(
            r#"{"PacketFilters": {"x": [{"SrcIPs": ["2.2.2.2"]}]}}"#,
        ));
        assert_eq!(
            n.take_filter_update(),
            Some(vec![rule("1.1.1.1"), rule("2.2.2.2")])
        );
        n.apply(response(r#"{"PacketFilters": {"base": null}}"#));
        assert_eq!(n.take_filter_update(), Some(vec![rule("2.2.2.2")]));

        // "*": null clears everything before the rest applies.
        n.apply(response(
            r#"{"PacketFilters": {"*": null, "y": [{"SrcIPs": ["3.3.3.3"]}]}}"#,
        ));
        assert_eq!(n.take_filter_update(), Some(vec![rule("3.3.3.3")]));

        // An empty PacketFilter means block everything new, not "no filter".
        n.apply(response(r#"{"PacketFilter": []}"#));
        assert_eq!(n.take_filter_update(), Some(vec![]));
    }
}
