//! The subset of Tailscale's `tailcfg` JSON types this client uses.
//!
//! Go marshals struct fields under their Go names (PascalCase) and nil slices
//! as `null`, so most fields here are renamed and use [`null_default`].

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

use crate::keys::{DiscoPublic, MachinePublic, NodePublic};

pub type NodeId = i64;

fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Hostinfo {
    #[serde(
        rename = "IPNVersion",
        skip_serializing_if = "String::is_empty",
        default
    )]
    pub ipn_version: String,
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty", default)]
    pub os: String,
    #[serde(
        rename = "OSVersion",
        skip_serializing_if = "String::is_empty",
        default
    )]
    pub os_version: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub hostname: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub go_arch: String,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none", default)]
    pub net_info: Option<NetInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetInfo {
    /// Home DERP region: where peers send to us when there is no direct path.
    #[serde(rename = "PreferredDERP", default)]
    pub preferred_derp: i32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpMap {
    /// Keyed by region ID as a decimal string (Go marshals map[int] that way).
    #[serde(deserialize_with = "null_default")]
    pub regions: std::collections::BTreeMap<String, DerpRegion>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: i32,
    pub region_code: String,
    pub region_name: String,
    pub avoid: bool,
    pub no_measure_no_home: bool,
    #[serde(deserialize_with = "null_default")]
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpNode {
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: i32,
    pub host_name: String,
    #[serde(rename = "IPv4")]
    pub ipv4: String,
    #[serde(rename = "STUNOnly")]
    pub stun_only: bool,
    /// 0 means 3478; -1 means this node does no STUN.
    #[serde(rename = "STUNPort")]
    pub stun_port: i32,
    /// 0 means 443.
    #[serde(rename = "DERPPort")]
    pub derp_port: u16,
    /// Plain HTTP instead of TLS; used by test setups such as Headscale over http.
    pub insecure_for_tests: bool,
}

impl DerpNode {
    pub fn url(&self) -> String {
        let (scheme, default_port) = if self.insecure_for_tests {
            ("http", 80)
        } else {
            ("https", 443)
        };
        let port = if self.derp_port == 0 {
            default_port
        } else {
            self.derp_port
        };
        format!("{scheme}://{}:{port}/derp", self.host_name)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RegisterResponseAuth {
    #[serde(rename = "AuthKey", skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterRequest {
    pub version: u16,
    pub node_key: NodePublic,
    pub old_node_key: NodePublic,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterResponseAuth>,
    /// Set to the AuthURL from a previous response to wait for interactive login.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub followup: String,
    pub hostinfo: Hostinfo,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Login {
    pub login_name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RegisterResponse {
    pub login: Login,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapRequest {
    pub version: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub compress: String,
    pub keep_alive: bool,
    pub node_key: NodePublic,
    pub disco_key: DiscoPublic,
    pub stream: bool,
    pub hostinfo: Hostinfo,
    /// `ip:port` strings, as netip.AddrPort marshals.
    pub endpoints: Vec<String>,
    pub omit_peers: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Node {
    #[serde(rename = "ID")]
    pub id: NodeId,
    pub name: String,
    pub key: NodePublic,
    pub machine: MachinePublic,
    pub disco_key: DiscoPublic,
    #[serde(deserialize_with = "null_default")]
    pub addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs", deserialize_with = "null_default")]
    pub allowed_ips: Vec<IpNet>,
    #[serde(deserialize_with = "null_default")]
    pub endpoints: Vec<String>,
    /// Legacy "127.3.3.40:<region>" form of the home DERP region.
    #[serde(rename = "DERP")]
    pub derp: String,
    #[serde(rename = "HomeDERP")]
    pub home_derp: i32,
    pub online: Option<bool>,
    pub machine_authorized: bool,
    pub expired: bool,
}

impl Node {
    /// Home DERP region, from HomeDERP or the legacy "127.3.3.40:N" string.
    pub fn derp_region(&self) -> i32 {
        if self.home_derp != 0 {
            return self.home_derp;
        }
        self.derp
            .strip_prefix("127.3.3.40:")
            .and_then(|r| r.parse().ok())
            .unwrap_or(0)
    }
}

/// Incremental change to one peer (MapResponse.PeersChangedPatch).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PeerChange {
    #[serde(rename = "NodeID")]
    pub node_id: NodeId,
    #[serde(rename = "DERPRegion")]
    pub derp_region: i32,
    pub endpoints: Option<Vec<String>>,
    pub key: Option<NodePublic>,
    pub disco_key: Option<DiscoPublic>,
    pub online: Option<bool>,
}

/// One packet filter rule: traffic from `src_ips` to `dst_ports` over
/// `ip_proto` is allowed in. Everything else that isn't a reply is dropped.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct FilterRule {
    /// "*", an IP, a CIDR, or a range "a-b".
    #[serde(rename = "SrcIPs", deserialize_with = "null_default")]
    pub src_ips: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub dst_ports: Vec<NetPortRange>,
    /// IP protocol numbers; empty means TCP, UDP, ICMPv4 and ICMPv6.
    #[serde(rename = "IPProto", deserialize_with = "null_default")]
    pub ip_proto: Vec<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct NetPortRange {
    /// "*", an IP, a CIDR, or a range "a-b".
    #[serde(rename = "IP")]
    pub ip: String,
    /// Deprecated prefix length for a plain `ip`.
    pub bits: Option<u8>,
    pub ports: PortRange,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MapResponse {
    pub keep_alive: bool,
    pub node: Option<Node>,
    /// When present, the full peer list (replaces what we had).
    pub peers: Option<Vec<Node>>,
    #[serde(deserialize_with = "null_default")]
    pub peers_changed: Vec<Node>,
    #[serde(deserialize_with = "null_default")]
    pub peers_removed: Vec<NodeId>,
    #[serde(deserialize_with = "null_default")]
    pub peers_changed_patch: Vec<PeerChange>,
    #[serde(rename = "DERPMap")]
    pub derp_map: Option<DerpMap>,
    pub domain: String,
    /// The full inbound packet filter; `None` (or null) means unchanged.
    pub packet_filter: Option<Vec<FilterRule>>,
    /// Named filter chunks, updated incrementally: a null value deletes that
    /// chunk, and a null "*" entry clears every chunk first.
    pub packet_filters: Option<std::collections::BTreeMap<String, Option<Vec<FilterRule>>>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_style_map_response() {
        let j = r#"{
            "Node": {"ID": 1, "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000001",
                     "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], "AllowedIPs": null,
                     "Endpoints": null, "DERP": "127.3.3.40:1", "Online": true},
            "Peers": [], "PeersRemoved": null, "DERPMap": {"Regions": {}}
        }"#;
        let m: MapResponse = serde_json::from_str(j).unwrap();
        assert!(m.derp_map.as_ref().unwrap().regions.is_empty());
        let n = m.node.unwrap();
        assert_eq!(n.derp_region(), 1);
        assert_eq!(n.id, 1);
        assert_eq!(n.addresses.len(), 2);
        assert!(n.allowed_ips.is_empty());
        assert_eq!(n.online, Some(true));
        assert!(m.peers.unwrap().is_empty());
        assert!(m.packet_filter.is_none());
    }

    #[test]
    fn parses_packet_filters() {
        let j = r#"{
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "100.64.0.1", "Bits": null,
                              "Ports": {"First": 22, "Last": 22}}], "IPProto": null}],
            "PacketFilters": {"*": null, "base": [{"SrcIPs": ["100.64.0.0/10"],
                              "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}]}
        }"#;
        let m: MapResponse = serde_json::from_str(j).unwrap();
        let f = m.packet_filter.unwrap();
        assert_eq!(f[0].src_ips, vec!["*"]);
        assert_eq!(
            f[0].dst_ports[0].ports,
            PortRange {
                first: 22,
                last: 22
            }
        );
        assert!(f[0].ip_proto.is_empty());
        let fs = m.packet_filters.unwrap();
        assert_eq!(fs["*"], None);
        assert_eq!(fs["base"].as_ref().unwrap()[0].dst_ports[0].ip, "*");
    }
}
