use crate::error::*;
use crate::ethernet::{EtherType, EthernetFrame};
use crate::ipv4::{IpProtocol, Ipv4Packet};
use crate::udp::UdpDatagram;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPayload<'a> {
    Udp(UdpDatagram<'a>),
    Unsupported(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPayload<'a> {
    Ipv4 {
        packet: Ipv4Packet<'a>,
        transport: TransportPayload<'a>,
    },
    Unsupported(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    ethernet: EthernetFrame<'a>,
    network: NetworkPayload<'a>,
}

impl<'a> Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        let ethernet = EthernetFrame::parse(buf)?;
        let network = match ethernet.get_ether_type() {
            EtherType::Ipv4 => {
                let ipv4_packet = Ipv4Packet::parse(ethernet.get_payload())?;
                let transport = match ipv4_packet.protocol() {
                    IpProtocol::Udp if ipv4_packet.fragment_offset() != 0 => {
                        let udp_datagram = UdpDatagram::parse(ipv4_packet.payload())?;
                        TransportPayload::Udp(udp_datagram)
                    }
                    _ => TransportPayload::Unsupported(ipv4_packet.payload()),
                };
                NetworkPayload::Ipv4 {
                    packet: ipv4_packet,
                    transport,
                }
            }
            _ => NetworkPayload::Unsupported(ethernet.get_payload()),
        };

        Ok(Self { ethernet, network })
    }

    pub fn ethernet(&self) -> EthernetFrame<'a> {
        self.ethernet
    }

    pub fn network(&self) -> NetworkPayload<'a> {
        self.network
    }
}
