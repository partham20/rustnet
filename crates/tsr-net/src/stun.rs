//! Just enough STUN (RFC 5389) to learn our public `ip:port`.
//!
//! The engine sends a Binding request from its WireGuard/disco UDP socket to
//! the STUN servers in the DERP map. The answer says which address and port
//! our NAT mapped that socket to, and that is the endpoint peers outside our
//! LAN can punch a direct path to.
//!
//! ```text
//! header: type u16 | length u16 | magic cookie 0x2112A442 | transaction id (12)
//! attr:   type u16 | length u16 | value, padded to 4 bytes
//! ```

use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub type TxId = [u8; 12];

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const HEADER_LEN: usize = 20;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Pre-RFC servers sent XOR-MAPPED-ADDRESS under this number.
const ATTR_XOR_MAPPED_ADDRESS_OLD: u16 = 0x8020;
/// Default STUN port, used when a DERP node's `STUNPort` is 0.
pub const DEFAULT_PORT: u16 = 3478;

pub fn new_txid() -> TxId {
    let mut t = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut t);
    t
}

/// A Binding request with no attributes.
pub fn binding_request(txid: TxId) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER_LEN);
    p.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&MAGIC_COOKIE);
    p.extend_from_slice(&txid);
    p
}

/// Could this datagram be STUN? (Never true for WireGuard or disco: WireGuard
/// message types are 1 to 4 followed by three zero bytes, disco starts "TS".)
pub fn is_stun(p: &[u8]) -> bool {
    p.len() >= HEADER_LEN && p[0] & 0xc0 == 0 && p[4..8] == MAGIC_COOKIE
}

/// Parse a Binding success response: its transaction id and the mapped
/// address it reports.
pub fn parse_response(p: &[u8]) -> Option<(TxId, SocketAddr)> {
    if !is_stun(p) || u16::from_be_bytes([p[0], p[1]]) != BINDING_SUCCESS {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let txid: TxId = p[8..20].try_into().ok()?;
    let mut attrs = p.get(HEADER_LEN..HEADER_LEN + len)?;
    let mut plain = None;
    while attrs.len() >= 4 {
        let typ = u16::from_be_bytes([attrs[0], attrs[1]]);
        let alen = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + alen)?;
        match typ {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_OLD => {
                if let Some(a) = parse_addr(value, Some(&txid)) {
                    return Some((txid, a));
                }
            }
            ATTR_MAPPED_ADDRESS => plain = plain.or_else(|| parse_addr(value, None)),
            _ => {}
        }
        let padded = (4 + alen + 3) & !3;
        attrs = attrs.get(padded..).unwrap_or_default();
    }
    plain.map(|a| (txid, a))
}

/// Decode a (XOR-)MAPPED-ADDRESS value. `xor` carries the transaction id for
/// the XOR form.
fn parse_addr(v: &[u8], xor: Option<&TxId>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE);
    if let Some(txid) = xor {
        key[4..].copy_from_slice(txid);
    }
    let x = |i: usize, b: u8| if xor.is_some() { b ^ key[i] } else { b };
    let port = u16::from_be_bytes([x(0, v[2]), x(1, v[3])]);
    let ip = match v[1] {
        1 if v.len() >= 8 => IpAddr::V4(Ipv4Addr::new(
            x(0, v[4]),
            x(1, v[5]),
            x(2, v[6]),
            x(3, v[7]),
        )),
        2 if v.len() >= 20 => {
            let mut o = [0u8; 16];
            for (i, b) in o.iter_mut().enumerate() {
                *b = x(i, v[4 + i]);
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a Binding success response the way a server would.
    fn response(txid: TxId, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (t, v) in attrs {
            body.extend_from_slice(&t.to_be_bytes());
            body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            body.extend_from_slice(v);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut p = Vec::new();
        p.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        p.extend_from_slice(&(body.len() as u16).to_be_bytes());
        p.extend_from_slice(&MAGIC_COOKIE);
        p.extend_from_slice(&txid);
        p.extend_from_slice(&body);
        p
    }

    #[test]
    fn request_is_recognised_as_stun() {
        let r = binding_request([7; 12]);
        assert_eq!(r.len(), 20);
        assert!(is_stun(&r));
        assert!(parse_response(&r).is_none(), "a request is not a response");
        // A WireGuard handshake initiation is not STUN.
        let mut wg = vec![0u8; 148];
        wg[0] = 1;
        assert!(!is_stun(&wg));
    }

    #[test]
    fn xor_mapped_ipv4() {
        // RFC 5769 section 2.2: 192.0.2.1:32853.
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let value = vec![0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43];
        let p = response(
            txid,
            &[
                (0x8022, b"test vector".to_vec()),
                (ATTR_XOR_MAPPED_ADDRESS, value),
            ],
        );
        assert_eq!(
            parse_response(&p),
            Some((txid, "192.0.2.1:32853".parse().unwrap()))
        );
    }

    #[test]
    fn xor_mapped_ipv6() {
        // RFC 5769 section 2.3: [2001:db8:1234:5678:11:2233:4455:6677]:32853.
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let value = vec![
            0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25,
            0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
        ];
        let p = response(txid, &[(ATTR_XOR_MAPPED_ADDRESS, value)]);
        assert_eq!(
            parse_response(&p).unwrap().1,
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap()
        );
    }

    #[test]
    fn plain_mapped_address_is_a_fallback() {
        let txid = [1; 12];
        let value = vec![0x00, 0x01, 0x1f, 0x90, 203, 0, 113, 9];
        let p = response(txid, &[(ATTR_MAPPED_ADDRESS, value)]);
        assert_eq!(
            parse_response(&p).unwrap().1,
            "203.0.113.9:8080".parse().unwrap()
        );
    }

    #[test]
    fn truncated_response_is_rejected() {
        let txid = [2; 12];
        let mut p = response(
            txid,
            &[(ATTR_XOR_MAPPED_ADDRESS, vec![0, 1, 0, 0, 0, 0, 0, 0])],
        );
        p.truncate(26);
        assert!(parse_response(&p).is_none());
    }
}
