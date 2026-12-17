use frameless::error::*;
use frameless::ipv4::IpProtocol;
use frameless::packet::{NetworkPayload, Packet, TransportPayload};
use frameless::udp::UdpDatagram;

#[test]
fn valid_hello_udp_packet() {
    let buf: &[u8] = [
        0x11, 0x11, 0x11, 0xFF, 0xFF, 0xFF, 0x08, 0x00, // IPv4 Header (20 bytes)
        0x45, 0x00, 0x00, 0x21, // Version (4), IHL (5), DSCP/ECN (0), Total Length (33)
        0x00, 0x01, 0x40,
        0x00, // Identification (1), Flags: Don't Fragment (0x40), Fragment Offset (0)
        0x40, 0x11, 0x73, 0x9C, // TTL (64), Protocol: UDP (17 / 0x11), IPv4 Header Checksum
        0xC0, 0xA8, 0x01, 0x01, // Source IP: 192.168.1.1
        0xC0, 0xA8, 0x01, 0x02, // Destination IP: 192.168.1.2
        // UDP Header (8 bytes)
        0xC0, 0x00, 0x1F, 0x90, // Source Port (49152), Destination Port (8080)
        0x00, 0x0D, 0x74, 0x35, // UDP Length (13 = 8 header + 5 data), UDP Checksum
        // Payload (5 bytes: "Hello")
        0x48, 0x65, 0x6C, 0x6C, 0x6F,
    ]
    .as_slice();

    let test_packet = Packet::parse(buf).unwrap();
    let ethernet = test_packet.ethernet();
    let network = test_packet.network();
    match network {
        NetworkPayload::Ipv4 { packet, transport } => {
            assert_eq!(packet.src_ip(), 0xC0A80101);
            assert_eq!(packet.dst_ip(), 0xC0A80102);
            assert_eq!(packet.protocol(), IpProtocol::Udp);

            match transport {
                Udp(udp_datagram) => {}
            }
        }
    }
}
