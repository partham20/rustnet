//! The WireGuard engine: one task that owns the UDP socket, every peer's
//! boringtun state machine, the DERP connections, and disco path finding.
//!
//! Packets from the OS arrive on an mpsc channel, are routed to a peer by
//! destination IP (longest AllowedIPs match), encrypted, and sent either
//! directly over UDP (once disco has confirmed a path) or through the peer's
//! home DERP region. Incoming UDP and DERP traffic is demultiplexed into disco
//! or WireGuard, decrypted, and handed back to the OS on another channel.
//!
//! Like Tailscale, the engine is lazy: it only handshakes with and pings a
//! peer while there is traffic to or from it.
//!
//! The engine also keeps our own endpoint list current: the LAN addresses of
//! this computer plus the public `ip:port` that STUN servers from the DERP map
//! see the socket as. Changes are published on [`EngineHandle::endpoints`] so
//! they can be reported to control.

use anyhow::Result;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tsr_control::bypass;
use tsr_control::tailcfg::{DerpMap, DerpNode, FilterRule};

use crate::derp::{self, DerpClient};
use crate::disco::{self, Disco, Message};
use crate::filter::{Filter, Verdict};
use crate::packet;
use crate::stun;

const MAX_PACKET: usize = 65535;
const TIMER_TICK: Duration = Duration::from_millis(250);
/// How often to disco-ping an active peer's endpoints while we have no direct path.
const DISCO_PING_UNCONFIRMED: Duration = Duration::from_secs(5);
/// How often to re-ping a confirmed path to keep NAT mappings fresh.
const DISCO_PING_CONFIRMED: Duration = Duration::from_secs(20);
/// A direct path with no traffic from the peer for this long is no longer trusted.
const PATH_TRUST: Duration = Duration::from_secs(60);
/// A peer with no traffic either way for this long is idle: no pings, no handshakes.
const ACTIVE_WINDOW: Duration = Duration::from_secs(120);
/// Disco pongs to pings that arrived over DERP report this magic address.
const DERP_MAGIC_IP: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);
/// How often to ask STUN servers for our public address and re-check our LAN
/// addresses. Also keeps the NAT mapping for our socket alive.
const STUN_INTERVAL: Duration = Duration::from_secs(25);
/// A STUN answer older than this no longer counts as one of our endpoints.
const STUN_TRUST: Duration = Duration::from_secs(65);
/// Give up on a STUN request after this long.
const STUN_TIMEOUT: Duration = Duration::from_secs(5);
/// Ask at most this many STUN servers each round.
const STUN_SERVERS: usize = 3;
/// How often to look up STUN server host names again.
const STUN_RESOLVE: Duration = Duration::from_secs(600);

/// What the control plane tells us about one peer.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub name: String,
    pub node_key: [u8; 32],
    pub disco_key: [u8; 32],
    pub allowed_ips: Vec<IpNet>,
    pub endpoints: Vec<SocketAddr>,
    /// Home DERP region; 0 if unknown.
    pub derp_region: i32,
}

pub struct Options {
    pub node_private: [u8; 32],
    pub disco_private: [u8; 32],
    pub derp_map: DerpMap,
    /// Our home region; 0 for none.
    pub home_derp: i32,
    /// Never use direct UDP (for testing the relay path).
    pub derp_only: bool,
}

pub enum Command {
    SetPeers(Vec<PeerConfig>),
    SetFilter(Vec<FilterRule>),
}

#[derive(Clone)]
pub struct EngineHandle {
    cmd: mpsc::Sender<Command>,
    pub local_addr: SocketAddr,
    /// Where peers can reach us: LAN addresses and STUN-discovered public
    /// addresses, all with our UDP port. Changes whenever either set changes.
    pub endpoints: watch::Receiver<Vec<SocketAddr>>,
}

impl EngineHandle {
    pub async fn set_peers(&self, peers: Vec<PeerConfig>) -> Result<()> {
        self.cmd
            .send(Command::SetPeers(peers))
            .await
            .map_err(|_| anyhow::anyhow!("engine stopped"))
    }

    /// Replace the inbound packet filter (the tailnet ACLs). Until this is
    /// first called, every inbound packet is allowed.
    pub async fn set_filter(&self, rules: Vec<FilterRule>) -> Result<()> {
        self.cmd
            .send(Command::SetFilter(rules))
            .await
            .map_err(|_| anyhow::anyhow!("engine stopped"))
    }
}

/// Where a packet came from, and so where replies go.
#[derive(Debug, Clone, Copy)]
enum Src {
    Udp(SocketAddr),
    Derp { region: i32, key: [u8; 32] },
}

impl std::fmt::Display for Src {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Src::Udp(a) => write!(f, "direct {a}"),
            Src::Derp { region, .. } => write!(f, "DERP region {region}"),
        }
    }
}

struct Peer {
    cfg: PeerConfig,
    tunn: Tunn,
    /// Direct path confirmed by a disco pong or an authenticated WireGuard packet.
    path: Option<SocketAddr>,
    path_seen: Instant,
    last_ping: Option<Instant>,
    last_active: Option<Instant>,
    /// A WireGuard session is up (for logging transitions only).
    connected: bool,
    /// Pings we sent and are waiting on: txid -> destination.
    pings: HashMap<disco::TxId, SocketAddr>,
}

impl Peer {
    fn path(&self) -> Option<SocketAddr> {
        self.path.filter(|_| self.path_seen.elapsed() < PATH_TRUST)
    }

    fn active(&self) -> bool {
        self.last_active
            .is_some_and(|t| t.elapsed() < ACTIVE_WINDOW)
    }

    fn via(&self, derp_only: bool) -> String {
        match self.path().filter(|_| !derp_only) {
            Some(p) => format!("direct {p}"),
            None if self.cfg.derp_region != 0 => format!("DERP region {}", self.cfg.derp_region),
            None => format!("{} candidate endpoints", self.cfg.endpoints.len()),
        }
    }

    fn candidates(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        // Our socket is IPv4-only for now.
        self.cfg.endpoints.iter().copied().filter(|e| e.is_ipv4())
    }
}

struct Engine {
    sock: Arc<UdpSocket>,
    opts: Options,
    static_private: StaticSecret,
    static_public: PublicKey,
    disco: Disco,
    peers: HashMap<[u8; 32], Peer>,
    by_index: HashMap<u32, [u8; 32]>,
    by_disco: HashMap<[u8; 32], [u8; 32]>,
    next_index: u32,
    derp: HashMap<i32, DerpClient>,
    derp_tx: mpsc::Sender<derp::Received>,
    to_os: mpsc::Sender<Vec<u8>>,
    /// [`bypass::generation`] the UDP socket was last pinned for.
    bypass_gen: u32,
    /// Resolved STUN servers, refreshed by a background task.
    stun_servers: Vec<SocketAddr>,
    stun_servers_rx: mpsc::Receiver<Vec<SocketAddr>>,
    /// Binding requests in flight: txid -> (server, sent at).
    stun_pending: HashMap<stun::TxId, (SocketAddr, Instant)>,
    /// Latest answer from each STUN server: server -> (our public address, when).
    stun_seen: HashMap<SocketAddr, (SocketAddr, Instant)>,
    last_stun: Option<Instant>,
    endpoints_tx: watch::Sender<Vec<SocketAddr>>,
    filter: Filter,
}

/// Bind the WireGuard/disco UDP socket, falling back to any free port when
/// `port` is taken (for example by the official Tailscale client).
pub async fn bind(port: u16) -> Result<UdpSocket> {
    let addr = |p| SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), p);
    match UdpSocket::bind(addr(port)).await {
        Ok(s) => Ok(s),
        Err(e) if port != 0 => {
            tracing::warn!("UDP port {port} unavailable ({e}); using a random port");
            Ok(UdpSocket::bind(addr(0)).await?)
        }
        Err(e) => Err(e.into()),
    }
}

/// Start the engine on its own task, using a socket from [`bind`].
///
/// * `from_os`: IP packets the OS wants to send into the tailnet.
/// * `to_os`: decrypted IP packets for the OS.
pub async fn spawn(
    opts: Options,
    sock: UdpSocket,
    mut from_os: mpsc::Receiver<Vec<u8>>,
    to_os: mpsc::Sender<Vec<u8>>,
) -> Result<EngineHandle> {
    let sock = Arc::new(sock);
    let local_addr = sock.local_addr()?;
    let static_private = StaticSecret::from(opts.node_private);
    let static_public = PublicKey::from(&static_private);
    let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
    let (derp_tx, mut derp_rx) = mpsc::channel(1024);
    let initial = if opts.derp_only {
        Vec::new()
    } else {
        sorted(crate::local_endpoints(local_addr.port()))
    };
    let (endpoints_tx, endpoints_rx) = watch::channel(initial);
    let (stun_servers_tx, stun_servers_rx) = mpsc::channel(1);
    if !opts.derp_only {
        let targets = stun_targets(&opts.derp_map, opts.home_derp);
        if targets.is_empty() {
            tracing::info!("no STUN servers in the DERP map; advertising LAN addresses only");
        } else {
            tokio::spawn(resolve_stun_servers(targets, stun_servers_tx));
        }
    }

    let mut e = Engine {
        sock: sock.clone(),
        static_private,
        static_public,
        disco: Disco::new(opts.disco_private),
        opts,
        peers: HashMap::new(),
        by_index: HashMap::new(),
        by_disco: HashMap::new(),
        next_index: 1,
        derp: HashMap::new(),
        derp_tx,
        to_os,
        bypass_gen: 0,
        stun_servers: Vec::new(),
        stun_servers_rx,
        stun_pending: HashMap::new(),
        stun_seen: HashMap::new(),
        last_stun: None,
        endpoints_tx,
        filter: Filter::default(),
    };
    // Connect to our home region right away so peers can reach us.
    if e.opts.home_derp != 0 {
        e.derp_client(e.opts.home_derp);
    }

    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_PACKET];
        let mut tick = tokio::time::interval(TIMER_TICK);
        loop {
            tokio::select! {
                r = sock.recv_from(&mut buf) => match r {
                    Ok((n, src)) if !e.opts.derp_only => e.on_packet(&buf[..n], Src::Udp(src)).await,
                    Ok(_) => {}
                    // Windows reports ICMP port-unreachable as a recv error; ignore it.
                    Err(err) => tracing::trace!("udp recv: {err}"),
                },
                Some(d) = derp_rx.recv() => {
                    e.on_packet(&d.packet, Src::Derp { region: d.region, key: d.src }).await;
                }
                Some(pkt) = from_os.recv() => e.on_os_packet(&pkt).await,
                Some(servers) = e.stun_servers_rx.recv() => {
                    tracing::debug!(?servers, "STUN servers");
                    e.stun_servers = servers;
                    // Ask right away rather than waiting for the next round.
                    e.last_stun = None;
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(Command::SetPeers(p)) => e.set_peers(p),
                    Some(Command::SetFilter(rules)) => e.filter.set_rules(&rules),
                    None => break,
                },
                _ = tick.tick() => e.on_tick().await,
            }
        }
        tracing::info!("engine stopped");
    });

    Ok(EngineHandle {
        cmd: cmd_tx,
        local_addr,
        endpoints: endpoints_rx,
    })
}

fn sorted(mut v: Vec<SocketAddr>) -> Vec<SocketAddr> {
    v.sort();
    v.dedup();
    v
}

/// STUN servers to ask, as (host, port): nodes of our home region first, then
/// one node from each other region, up to [`STUN_SERVERS`]. A node's `IPv4`
/// field is used when set, so no DNS lookup is needed for it.
fn stun_targets(map: &DerpMap, home: i32) -> Vec<(String, u16)> {
    let stun_node = |n: &DerpNode| -> Option<(String, u16)> {
        let port = match n.stun_port {
            -1 => return None,
            0 => stun::DEFAULT_PORT,
            p => u16::try_from(p).ok()?,
        };
        let host = if !n.ipv4.is_empty() {
            n.ipv4.clone()
        } else if !n.host_name.is_empty() {
            n.host_name.clone()
        } else {
            return None;
        };
        Some((host, port))
    };
    let home_nodes = map
        .regions
        .get(&home.to_string())
        .into_iter()
        .flat_map(|r| r.nodes.iter().filter_map(stun_node));
    let others = map
        .regions
        .values()
        .filter(|r| r.region_id != home && !r.avoid)
        .filter_map(|r| r.nodes.iter().find_map(stun_node));
    let mut out: Vec<(String, u16)> = Vec::new();
    for t in home_nodes.chain(others) {
        if out.len() == STUN_SERVERS {
            break;
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Look up STUN server addresses (IPv4 only, like our socket) now and every
/// [`STUN_RESOLVE`], handing each result to the engine.
async fn resolve_stun_servers(targets: Vec<(String, u16)>, tx: mpsc::Sender<Vec<SocketAddr>>) {
    loop {
        let mut addrs = Vec::new();
        for (host, port) in &targets {
            match tokio::net::lookup_host((host.as_str(), *port)).await {
                Ok(found) => {
                    if let Some(a) = found.into_iter().find(|a| a.is_ipv4()) {
                        addrs.push(a);
                    }
                }
                Err(e) => tracing::debug!("resolving STUN server {host}: {e}"),
            }
        }
        if !addrs.is_empty() && tx.send(addrs).await.is_err() {
            return;
        }
        tokio::time::sleep(STUN_RESOLVE).await;
    }
}

impl Engine {
    fn derp_client(&mut self, region: i32) -> Option<DerpClient> {
        if let Some(c) = self.derp.get(&region) {
            return Some(c.clone());
        }
        let r = self.opts.derp_map.regions.get(&region.to_string())?.clone();
        let c = derp::spawn(
            r,
            self.opts.node_private,
            region == self.opts.home_derp,
            self.derp_tx.clone(),
        );
        self.derp.insert(region, c.clone());
        Some(c)
    }

    fn set_peers(&mut self, configs: Vec<PeerConfig>) {
        let wanted: HashMap<[u8; 32], PeerConfig> =
            configs.into_iter().map(|c| (c.node_key, c)).collect();
        self.peers.retain(|k, _| wanted.contains_key(k));
        self.by_index.retain(|_, k| wanted.contains_key(k));
        self.by_disco.clear();

        for (key, cfg) in wanted {
            self.by_disco.insert(cfg.disco_key, key);
            if let Some(p) = self.peers.get_mut(&key) {
                // Keep endpoints we learned from disco on top of the netmap's.
                let learned: Vec<_> = p
                    .cfg
                    .endpoints
                    .iter()
                    .filter(|e| !cfg.endpoints.contains(e))
                    .copied()
                    .collect();
                p.cfg = cfg;
                p.cfg.endpoints.extend(learned);
                continue;
            }
            let index = self.next_index;
            self.next_index += 1;
            // No persistent keepalive: disco keeps paths warm, and idle peers stay quiet.
            let tunn = Tunn::new(
                self.static_private.clone(),
                PublicKey::from(key),
                None,
                None,
                index,
                None,
            );
            tracing::debug!(peer = %cfg.name, endpoints = ?cfg.endpoints, derp = cfg.derp_region, "adding peer");
            self.by_index.insert(index, key);
            self.peers.insert(
                key,
                Peer {
                    cfg,
                    tunn,
                    path: None,
                    path_seen: Instant::now(),
                    last_ping: None,
                    last_active: None,
                    connected: false,
                    pings: HashMap::new(),
                },
            );
        }
        tracing::info!(peers = self.peers.len(), "netmap applied");
    }

    fn route(&self, dst: IpAddr) -> Option<[u8; 32]> {
        self.peers
            .iter()
            .flat_map(|(k, p)| p.cfg.allowed_ips.iter().map(move |n| (k, n)))
            .filter(|(_, n)| n.contains(&dst))
            .max_by_key(|(_, n)| n.prefix_len())
            .map(|(k, _)| *k)
    }

    /// Send a WireGuard datagram to a peer: on its direct path if there is one,
    /// else through its home DERP region, else to every candidate endpoint.
    async fn send_wg(&mut self, key: &[u8; 32], data: &[u8]) {
        let Some(p) = self.peers.get(key) else { return };
        if !self.opts.derp_only {
            if let Some(path) = p.path() {
                let _ = self.sock.send_to(data, path).await;
                return;
            }
        }
        let region = p.cfg.derp_region;
        if region != 0 {
            if let Some(c) = self.derp_client(region) {
                c.send(*key, data.to_vec());
                return;
            }
        }
        if !self.opts.derp_only {
            let candidates: Vec<_> = self.peers[key].candidates().collect();
            for ep in candidates {
                let _ = self.sock.send_to(data, ep).await;
            }
        }
    }

    async fn reply(&mut self, src: Src, data: &[u8]) {
        match src {
            Src::Udp(addr) => {
                let _ = self.sock.send_to(data, addr).await;
            }
            Src::Derp { region, key } => {
                if let Some(c) = self.derp_client(region) {
                    c.send(key, data.to_vec());
                }
            }
        }
    }

    async fn on_os_packet(&mut self, pkt: &[u8]) {
        let Some(dst) = packet::dst_addr(pkt) else {
            return;
        };
        let Some(key) = self.route(dst) else {
            tracing::trace!(%dst, "no peer for destination");
            return;
        };
        self.filter.outbound(pkt);
        let mut out = vec![0u8; pkt.len() + 148];
        let peer = self.peers.get_mut(&key).unwrap();
        let was_active = peer.active();
        peer.last_active = Some(Instant::now());
        let result = match peer.tunn.encapsulate(pkt, &mut out) {
            TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
            TunnResult::Err(e) => {
                tracing::debug!("encapsulate: {e:?}");
                None
            }
            _ => None,
        };
        if !was_active {
            tracing::info!(peer = %peer.cfg.name, %dst, via = %peer.via(self.opts.derp_only), "connecting");
            // Waking up an idle peer: start looking for a direct path now.
            self.disco_ping(&key).await;
        }
        if let Some(d) = result {
            self.send_wg(&key, &d).await;
        }
    }

    async fn on_packet(&mut self, data: &[u8], src: Src) {
        if let Src::Udp(from) = src {
            // Only from a server we asked, so a WireGuard packet whose bytes
            // happen to look like STUN is never mistaken for it.
            if stun::is_stun(data) && self.stun_servers.contains(&from) {
                self.on_stun(data, from);
                return;
            }
        }
        if disco::is_disco(data) {
            self.on_disco(data, src).await;
            return;
        }
        let key = match Tunn::parse_incoming_packet(data) {
            Ok(Packet::HandshakeInit(ref init)) => {
                match parse_handshake_anon(&self.static_private, &self.static_public, init) {
                    Ok(half) if self.peers.contains_key(&half.peer_static_public) => {
                        half.peer_static_public
                    }
                    _ => return,
                }
            }
            // Handshake response, cookie reply and data all carry our receiver
            // index; boringtun puts the peer index in the top 24 bits.
            Ok(_) => {
                let off = if data[0] == 2 { 8 } else { 4 };
                let idx = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) >> 8;
                match self.by_index.get(&idx) {
                    Some(k) => *k,
                    None => return,
                }
            }
            Err(_) => return,
        };
        if let Src::Derp { key: from, .. } = src {
            if from != key {
                return;
            }
        }

        let src_ip = match src {
            Src::Udp(a) => Some(a.ip()),
            Src::Derp { .. } => None,
        };
        let mut out = vec![0u8; MAX_PACKET];
        let mut datagram: &[u8] = data;
        loop {
            let peer = self.peers.get_mut(&key).unwrap();
            let res = peer.tunn.decapsulate(src_ip, datagram, &mut out);
            let ok = !matches!(res, TunnResult::Err(_));
            if ok {
                peer.last_active = Some(Instant::now());
                if !peer.connected && !matches!(res, TunnResult::Done) {
                    peer.connected = true;
                    tracing::info!(peer = %peer.cfg.name, via = %src, "WireGuard session up");
                }
                if let Src::Udp(addr) = src {
                    // Authenticated WireGuard from this address: it's a working path.
                    peer.path = Some(addr);
                    peer.path_seen = Instant::now();
                }
            }
            match res {
                TunnResult::WriteToNetwork(d) => {
                    let d = d.to_vec();
                    self.reply(src, &d).await;
                    // Flush anything boringtun queued during the handshake.
                    datagram = &[];
                    continue;
                }
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    // WireGuard's cryptokey routing: a peer may only send from
                    // addresses in its AllowedIPs, so it can't pose as another.
                    let from_allowed = packet::src_addr(p)
                        .is_some_and(|ip| peer.cfg.allowed_ips.iter().any(|n| n.contains(&ip)));
                    if !from_allowed {
                        tracing::debug!(peer = %peer.cfg.name, src = ?packet::src_addr(p), "dropped: source outside the peer's AllowedIPs");
                    } else if self.filter.inbound(p) == Verdict::Accept {
                        let _ = self.to_os.send(p.to_vec()).await;
                    }
                }
                TunnResult::Done => {}
                TunnResult::Err(e) => tracing::debug!(peer = %peer.cfg.name, "decapsulate: {e:?}"),
            }
            break;
        }
    }

    async fn on_disco(&mut self, data: &[u8], src: Src) {
        let Some(sender) = disco::sender(data) else {
            return;
        };
        let Some(key) = self.by_disco.get(&sender).copied() else {
            tracing::debug!(?src, "disco from unknown key");
            return;
        };
        let msg = match self.disco.open(data) {
            Ok((_, m)) => m,
            Err(e) => {
                tracing::debug!(?src, "disco: {e:#}");
                return;
            }
        };
        let peer = self.peers.get_mut(&key).unwrap();
        match msg {
            Message::Ping { txid, node_key } => {
                if node_key != key {
                    tracing::debug!(peer = %peer.cfg.name, "disco ping with mismatched node key");
                    return;
                }
                tracing::debug!(peer = %peer.cfg.name, ?src, "disco ping");
                let seen_as = match src {
                    Src::Udp(a) => {
                        if !peer.cfg.endpoints.contains(&a) {
                            peer.cfg.endpoints.push(a);
                        }
                        a
                    }
                    Src::Derp { region, .. } => {
                        SocketAddr::new(DERP_MAGIC_IP.into(), region as u16)
                    }
                };
                let pong = self
                    .disco
                    .seal(&peer.cfg.disco_key, &Message::Pong { txid, src: seen_as });
                self.reply(src, &pong).await;
            }
            Message::Pong { txid, src: seen_as } => {
                if let Some(dst) = peer.pings.remove(&txid) {
                    if peer.path() != Some(dst) {
                        tracing::info!(peer = %peer.cfg.name, path = %dst, %seen_as, "direct path confirmed");
                    }
                    peer.path = Some(dst);
                    peer.path_seen = Instant::now();
                }
            }
            Message::CallMeMaybe { endpoints } => {
                tracing::debug!(peer = %peer.cfg.name, ?endpoints, "call-me-maybe");
                for e in endpoints {
                    if !peer.cfg.endpoints.contains(&e) {
                        peer.cfg.endpoints.push(e);
                    }
                }
                peer.last_active = Some(Instant::now());
                self.disco_ping(&key).await;
            }
        }
    }

    /// Ping the peer's endpoints over UDP. Without a direct path, also ask it
    /// (through DERP) to ping us back, which opens NAT mappings both ways.
    async fn disco_ping(&mut self, key: &[u8; 32]) {
        if self.opts.derp_only {
            return;
        }
        let node_public = self.static_public.to_bytes();
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        peer.last_ping = Some(Instant::now());
        peer.pings.clear();
        let direct = peer.path();
        let targets: Vec<SocketAddr> = match direct {
            Some(p) => vec![p],
            None => peer.candidates().collect(),
        };
        for dst in targets {
            let txid = disco::new_txid();
            peer.pings.insert(txid, dst);
            let pkt = self.disco.seal(
                &peer.cfg.disco_key,
                &Message::Ping {
                    txid,
                    node_key: node_public,
                },
            );
            let _ = self.sock.send_to(&pkt, dst).await;
        }
        let region = peer.cfg.derp_region;
        if direct.is_none() && region != 0 {
            let endpoints = self.endpoints_tx.borrow().clone();
            let cmm = self
                .disco
                .seal(&peer.cfg.disco_key, &Message::CallMeMaybe { endpoints });
            if let Some(c) = self.derp_client(region) {
                c.send(*key, cmm);
            }
        }
    }

    /// A STUN answer: remember what this server sees us as.
    fn on_stun(&mut self, data: &[u8], from: SocketAddr) {
        let Some((txid, mapped)) = stun::parse_response(data) else {
            return;
        };
        if self.stun_pending.remove(&txid).map(|(s, _)| s) != Some(from) {
            return;
        }
        if !mapped.is_ipv4() {
            return;
        }
        let previous = self.stun_seen.insert(from, (mapped, Instant::now()));
        if previous.map(|(a, _)| a) != Some(mapped) {
            tracing::debug!(server = %from, %mapped, "STUN");
        }
        self.refresh_endpoints();
    }

    /// Recompute our endpoints and publish them if they changed.
    fn refresh_endpoints(&mut self) {
        if self.opts.derp_only {
            return;
        }
        let port = self.sock.local_addr().map(|a| a.port()).unwrap_or(0);
        self.stun_seen
            .retain(|_, (_, seen)| seen.elapsed() < STUN_TRUST);
        let public: Vec<SocketAddr> = self.stun_seen.values().map(|(a, _)| *a).collect();
        let mut all = crate::local_endpoints(port);
        all.extend(public.iter().copied());
        let all = sorted(all);
        self.endpoints_tx.send_if_modified(|cur| {
            if *cur == all {
                return false;
            }
            tracing::info!(endpoints = ?all, "our endpoints changed");
            *cur = all;
            true
        });
    }

    /// Ask every STUN server for our public address.
    async fn stun_round(&mut self) {
        self.last_stun = Some(Instant::now());
        self.stun_pending
            .retain(|_, (_, sent)| sent.elapsed() < STUN_TIMEOUT);
        for server in self.stun_servers.clone() {
            let txid = stun::new_txid();
            self.stun_pending.insert(txid, (server, Instant::now()));
            if let Err(e) = self
                .sock
                .send_to(&stun::binding_request(txid), server)
                .await
            {
                tracing::debug!(%server, "STUN request: {e}");
            }
        }
        // Also picks up LAN address changes (Wi-Fi to Ethernet, new DHCP lease).
        self.refresh_endpoints();
    }

    async fn on_tick(&mut self) {
        let generation = bypass::generation();
        if generation != self.bypass_gen {
            self.bypass_gen = generation;
            if let Err(e) = bypass::pin_udp(&self.sock) {
                tracing::warn!("pinning the UDP socket to the physical interface: {e}");
            }
            // The socket may now leave through another network: ask again.
            self.last_stun = None;
        }
        if !self.opts.derp_only && self.last_stun.is_none_or(|t| t.elapsed() >= STUN_INTERVAL) {
            self.stun_round().await;
        }
        let keys: Vec<_> = self.peers.keys().copied().collect();
        let mut out = vec![0u8; MAX_PACKET];
        for key in keys {
            let peer = self.peers.get_mut(&key).unwrap();
            if !peer.active() {
                continue;
            }
            let interval = if peer.path().is_some() {
                DISCO_PING_CONFIRMED
            } else {
                DISCO_PING_UNCONFIRMED
            };
            let due = peer.last_ping.is_none_or(|t| t.elapsed() >= interval);
            let timer_out = match peer.tunn.update_timers(&mut out) {
                TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
                TunnResult::Err(boringtun::noise::errors::WireGuardError::ConnectionExpired) => {
                    tracing::warn!(peer = %peer.cfg.name, via = %peer.via(self.opts.derp_only), "no answer from peer; giving up until there is new traffic");
                    peer.connected = false;
                    peer.last_active = None;
                    None
                }
                TunnResult::Err(e) => {
                    tracing::trace!("timers: {e:?}");
                    None
                }
                _ => None,
            };
            if let Some(d) = timer_out {
                self.send_wg(&key, &d).await;
            }
            if due {
                self.disco_ping(&key).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;
    use tsr_control::tailcfg::DerpRegion;

    fn node(region: i32, host: &str, ipv4: &str, stun_port: i32) -> DerpNode {
        DerpNode {
            region_id: region,
            host_name: host.into(),
            ipv4: ipv4.into(),
            stun_port,
            ..Default::default()
        }
    }

    fn region(id: i32, nodes: Vec<DerpNode>) -> (String, DerpRegion) {
        (
            id.to_string(),
            DerpRegion {
                region_id: id,
                nodes,
                ..Default::default()
            },
        )
    }

    /// A STUN server on localhost that says it sees every client as `mapped`.
    async fn fake_stun_server(mapped: SocketAddrV4) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                let mut r = vec![0x01, 0x01, 0x00, 0x0c];
                r.extend_from_slice(&buf[4..20]); // cookie + txid
                r.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                r.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
                let ip = u32::from(*mapped.ip()) ^ 0x2112_a442;
                r.extend_from_slice(&ip.to_be_bytes());
                let _ = sock.send_to(&r, from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn stun_answer_becomes_an_endpoint() {
        let public: SocketAddrV4 = "203.0.113.7:4444".parse().unwrap();
        let server = fake_stun_server(public).await;
        let map = DerpMap {
            regions: [region(
                1,
                vec![node(1, "", "127.0.0.1", i32::from(server.port()))],
            )]
            .into_iter()
            .collect(),
        };
        let opts = Options {
            node_private: [1; 32],
            disco_private: [2; 32],
            derp_map: map,
            home_derp: 0,
            derp_only: false,
        };
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_to_engine, from_os) = mpsc::channel(1);
        let (to_os, _from_engine) = mpsc::channel(1);
        let handle = spawn(opts, sock, from_os, to_os).await.unwrap();
        let mut endpoints = handle.endpoints.clone();
        let found = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if endpoints.borrow_and_update().contains(&public.into()) {
                    return;
                }
                endpoints.changed().await.unwrap();
            }
        })
        .await;
        assert!(found.is_ok(), "endpoints: {:?}", handle.endpoints.borrow());
    }

    #[test]
    fn stun_targets_prefer_home_region() {
        let map = DerpMap {
            regions: [
                region(1, vec![node(1, "a.example", "192.0.2.1", 0)]),
                region(
                    2,
                    vec![
                        node(2, "b1.example", "", 3479),
                        node(2, "b2.example", "192.0.2.3", 0),
                    ],
                ),
                region(3, vec![node(3, "c.example", "192.0.2.4", -1)]),
                region(4, vec![node(4, "d.example", "", 0)]),
            ]
            .into_iter()
            .collect(),
        };
        assert_eq!(
            stun_targets(&map, 2),
            vec![
                ("b1.example".to_string(), 3479),
                ("192.0.2.3".to_string(), 3478),
                ("192.0.2.1".to_string(), 3478),
            ]
        );
        // No home region: one node per region, skipping nodes with STUN off.
        assert_eq!(
            stun_targets(&map, 0),
            vec![
                ("192.0.2.1".to_string(), 3478),
                ("b1.example".to_string(), 3479),
                ("d.example".to_string(), 3478),
            ]
        );
    }

    use tsr_control::tailcfg::{NetPortRange, PortRange};

    struct Node {
        node_private: [u8; 32],
        disco_private: [u8; 32],
        ip: Ipv4Addr,
    }

    impl Node {
        fn new(seed: u8, ip: Ipv4Addr) -> Self {
            Node {
                node_private: [seed; 32],
                disco_private: [seed.wrapping_add(100); 32],
                ip,
            }
        }

        fn peer_config(&self, port: u16) -> PeerConfig {
            PeerConfig {
                name: self.ip.to_string(),
                node_key: PublicKey::from(&StaticSecret::from(self.node_private)).to_bytes(),
                disco_key: Disco::new(self.disco_private).public(),
                allowed_ips: vec![IpNet::from(IpAddr::V4(self.ip))],
                endpoints: vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)],
                derp_region: 0,
            }
        }

        async fn start(&self) -> (EngineHandle, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
            let opts = Options {
                node_private: self.node_private,
                disco_private: self.disco_private,
                derp_map: DerpMap::default(),
                home_derp: 0,
                derp_only: false,
            };
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (inject, from_os) = mpsc::channel(16);
            let (to_os, received) = mpsc::channel(16);
            let h = spawn(opts, sock, from_os, to_os).await.unwrap();
            (h, inject, received)
        }
    }

    /// Two engines on localhost, each knowing the other as a peer.
    async fn pair() -> (
        (EngineHandle, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>),
        (EngineHandle, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>),
    ) {
        let a = Node::new(1, Ipv4Addr::new(100, 64, 0, 1));
        let b = Node::new(2, Ipv4Addr::new(100, 64, 0, 2));
        let ea = a.start().await;
        let eb = b.start().await;
        ea.0.set_peers(vec![b.peer_config(eb.0.local_addr.port())])
            .await
            .unwrap();
        eb.0.set_peers(vec![a.peer_config(ea.0.local_addr.port())])
            .await
            .unwrap();
        (ea, eb)
    }

    fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, seq: u16) -> Vec<u8> {
        packet::icmp_echo_request(src, dst, 1, seq)
    }

    /// Send echo requests from A until one arrives at B, or give up.
    async fn delivered(
        inject: &mpsc::Sender<Vec<u8>>,
        received: &mut mpsc::Receiver<Vec<u8>>,
        src: Ipv4Addr,
    ) -> bool {
        let dst = Ipv4Addr::new(100, 64, 0, 2);
        for seq in 0..10 {
            inject.send(icmp_echo(src, dst, seq)).await.unwrap();
            if let Ok(Some(p)) =
                tokio::time::timeout(Duration::from_millis(300), received.recv()).await
            {
                assert_eq!(packet::dst_addr(&p), Some(dst.into()));
                return true;
            }
        }
        false
    }

    #[tokio::test]
    async fn packets_cross_between_two_engines() {
        let ((_ha, inject_a, _), (_hb, _, mut recv_b)) = pair().await;
        assert!(delivered(&inject_a, &mut recv_b, Ipv4Addr::new(100, 64, 0, 1)).await);
    }

    #[tokio::test]
    async fn spoofed_source_is_dropped() {
        let ((_ha, inject_a, _), (_hb, _, mut recv_b)) = pair().await;
        // A claims to be 100.64.0.9, which is not in its AllowedIPs at B.
        assert!(!delivered(&inject_a, &mut recv_b, Ipv4Addr::new(100, 64, 0, 9)).await);
    }

    #[tokio::test]
    async fn packet_filter_applies_to_inbound() {
        let ((_ha, inject_a, _), (hb, _, mut recv_b)) = pair().await;
        // B only lets 100.64.0.1 reach TCP port 22: pings are dropped.
        hb.set_filter(vec![FilterRule {
            src_ips: vec!["100.64.0.1".into()],
            dst_ports: vec![NetPortRange {
                ip: "100.64.0.2".into(),
                bits: None,
                ports: PortRange {
                    first: 22,
                    last: 22,
                },
            }],
            ip_proto: vec![6],
        }])
        .await
        .unwrap();
        assert!(!delivered(&inject_a, &mut recv_b, Ipv4Addr::new(100, 64, 0, 1)).await);
        // Allowing ICMP lets them through.
        hb.set_filter(vec![FilterRule {
            src_ips: vec!["*".into()],
            dst_ports: vec![NetPortRange {
                ip: "*".into(),
                bits: None,
                ports: PortRange {
                    first: 0,
                    last: 65535,
                },
            }],
            ip_proto: vec![],
        }])
        .await
        .unwrap();
        assert!(delivered(&inject_a, &mut recv_b, Ipv4Addr::new(100, 64, 0, 1)).await);
    }
}
