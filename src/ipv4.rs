use crate::error::*;
use crate::cursor::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

pub struct Ipv4Packet<'a> {
    version: u8,
    ihl: u8,
    dscp_ecn: u8,
    total_len: u16,
    identification: u16,
    flags: u8,
    fragment_offset: u16,
    ttl: u8,
    protocol: IpProtocol,
    checksum: u16,
    src_ip: [u8; 4],
    options: &'a [u8],
    payload: &'a [u8],
}



impl<'a> Ipv4Packet<'a>{
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError>{
        let
        let version = match
    }
}
