use crate::cursor::*;
use crate::error::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

impl From<u8> for IpProtocol {
    fn from(num: u8) -> Self {
        match num {
            1 => IpProtocol::Icmp,
            6 => IpProtocol::Tcp,
            17 => IpProtocol::Udp,
            _ => IpProtocol::Other(num),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    dst_ip: [u8; 4],
    options: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Ipv4Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        let mut cursor = Cursor::new(buf);
        let raw_version_ihl = cursor.read_u8()?;
        let version = raw_version_ihl >> 4;
        let ihl = raw_version_ihl & 0x0F;

        if version != 4 {
            return Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 0,
                reason: InvalidReason::UnsupportedVersion(version),
            });
        }

        if ihl < 5 {
            return Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 0,
                reason: InvalidReason::InvalidHeaderLength(ihl),
            });
        }

        let header_len = (ihl as usize) * 4;
        let dscp_ecn = cursor.read_u8()?;
        let total_len = cursor.read_u16_be()?;

        if (total_len as usize) < header_len {
            return Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 2,
                reason: InvalidReason::TotalLengthTooSmall {
                    total: total_len,
                    header: header_len,
                },
            });
        }

        let identification = cursor.read_u16_be()?;
        let raw_flags_fragent_offset = cursor.read_u16_be()?;

        let flags: u8 = (raw_flags_fragent_offset >> 0xD) as u8;
        let fragment_offset: u16 = raw_flags_fragent_offset & 0x1FFF;
        let ttl = cursor.read_u8()?;
        let protocol: IpProtocol = cursor.read_u8()?.into();

        let checksum = cursor.read_u16_be()?;
        let src_ip = Self::read_ip(&mut cursor)?;
        let dst_ip = Self::read_ip(&mut cursor)?;

        let options = cursor.read_slice(header_len - 20)?;
        let payload = cursor.read_slice((total_len as usize) - header_len)?;

        Ok(Self {
            version,
            ihl,
            dscp_ecn,
            total_len,
            identification,
            flags,
            fragment_offset,
            ttl,
            protocol,
            checksum,
            src_ip,
            dst_ip,
            options,
            payload,
        })
    }

    fn read_ip(cursor: &mut Cursor) -> Result<[u8; 4], ParseError> {
        let raw_ip = cursor.read_slice(4)?;
        let mut ip = [0u8; 4];
        ip.copy_from_slice(raw_ip);
        Ok(ip)
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn ihl(&self) -> u8 {
        self.ihl
    }

    pub fn dscp_ecn(&self) -> u8 {
        self.dscp_ecn
    }

    pub fn total_len(&self) -> u16 {
        self.total_len
    }

    pub fn identification(&self) -> u16 {
        self.identification
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn fragment_offset(&self) -> u16 {
        self.fragment_offset
    }

    pub fn ttl(&self) -> u8 {
        self.ttl
    }

    pub fn protocol(&self) -> IpProtocol {
        self.protocol
    }

    pub fn checksum(&self) -> u16 {
        self.checksum
    }

    pub fn src_ip(&self) -> [u8; 4] {
        self.src_ip
    }

    pub fn options(&self) -> &'a [u8] {
        self.options
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub fn dst_ip(&self) -> [u8; 4] {
        self.dst_ip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_minimal_packet() {
        let buf = [
            0x45, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x14, // Total Length: 20 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf).unwrap();

        let test_version = packet.version();
        let test_ihl = packet.ihl();
        let test_dspc_ecn = packet.dscp_ecn();
        let test_total_len = packet.total_len();
        let test_identification = packet.identification();
        let test_flags = packet.flags();
        let test_fragment_offset = packet.fragment_offset();
        let test_ttl = packet.ttl();
        let test_protocol = packet.protocol();
        let test_checksum = packet.checksum();
        let test_src_ip = packet.src_ip();
        let test_dst_ip = packet.dst_ip();
        let test_options = packet.options();
        let test_payload = packet.payload();

        assert_eq!(test_version, 4);
        assert_eq!(test_ihl, 5);
        assert_eq!(test_dspc_ecn, 0);
        assert_eq!(test_total_len, 20);
        assert_eq!(test_identification, 0x01);
        assert_eq!(test_flags, 2);
        assert_eq!(test_fragment_offset, 0);
        assert_eq!(test_ttl, 64);
        assert_eq!(test_protocol, IpProtocol::Udp);
        assert_eq!(test_checksum, 0xB6AA);
        assert_eq!(test_src_ip, [0xC0, 0x00, 0x02, 0x01]);
        assert_eq!(test_dst_ip, [0xC0, 0x00, 0x02, 0x02]);
        assert_eq!(test_options, [].as_slice());
        assert_eq!(test_payload, [].as_slice());
    }

    #[test]
    fn valid_options_and_ignore_padding() {
        let buf = [
            0x46, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x1A, // Total Length: 20 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
            0xDE, 0xAD, 0xBE, 0xEF, // 4 Option bytes
            0xCA, 0xFE, 0x00, 0x00, // 2 Payload bytes, 2 Padding bytes
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf).unwrap();

        let test_version = packet.version();
        let test_ihl = packet.ihl();
        let test_dspc_ecn = packet.dscp_ecn();
        let test_total_len = packet.total_len();
        let test_identification = packet.identification();
        let test_flags = packet.flags();
        let test_fragment_offset = packet.fragment_offset();
        let test_ttl = packet.ttl();
        let test_protocol = packet.protocol();
        let test_checksum = packet.checksum();
        let test_src_ip = packet.src_ip();
        let test_dst_ip = packet.dst_ip();
        let test_options = packet.options();
        let test_payload = packet.payload();

        assert_eq!(test_version, 4);
        assert_eq!(test_ihl, 6);
        assert_eq!(test_dspc_ecn, 0);
        assert_eq!(test_total_len, 26);
        assert_eq!(test_identification, 0x01);
        assert_eq!(test_flags, 2);
        assert_eq!(test_fragment_offset, 0);
        assert_eq!(test_ttl, 64);
        assert_eq!(test_protocol, IpProtocol::Udp);
        assert_eq!(test_checksum, 0xB6AA);
        assert_eq!(test_src_ip, [0xC0, 0x00, 0x02, 0x01]);
        assert_eq!(test_dst_ip, [0xC0, 0x00, 0x02, 0x02]);
        assert_eq!(test_options, [0xDE, 0xAD, 0xBE, 0xEF].as_slice());
        assert_eq!(test_payload, [0xCA, 0xFE].as_slice());
    }

    #[test]
    fn invalid_version() {
        let buf = [
            0x65, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x1A, // Total Length: 20 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
            0xDE, 0xAD, 0xBE, 0xEF, // 4 Option bytes
            0xCA, 0xFE, 0x00, 0x00, // 2 Payload bytes, 2 Padding bytes
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf);
        assert_eq!(
            packet,
            Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 0,
                reason: InvalidReason::UnsupportedVersion(6)
            })
        );
    }
    #[test]
    fn header_length_too_small() {
        let buf = [
            0x43, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x1A, // Total Length: 20 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
            0xDE, 0xAD, 0xBE, 0xEF, // 4 Option bytes
            0xCA, 0xFE, 0x00, 0x00, // 2 Payload bytes, 2 Padding bytes
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf);
        assert_eq!(
            packet,
            Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 0,
                reason: InvalidReason::InvalidHeaderLength(3)
            })
        );
    }

    #[test]
    fn total_length_too_small() {
        let buf = [
            0x45, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x0C, // Total Length: 12 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
            0xDE, 0xAD, 0xBE, 0xEF, // 4 Option bytes
            0xCA, 0xFE, 0x00, 0x00, // 2 Payload bytes, 2 Padding bytes
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf);
        assert_eq!(
            packet,
            Err(ParseError::Malformed {
                layer: Layer::IPv4,
                offset: 2,
                reason: InvalidReason::TotalLengthTooSmall {
                    total: 12,
                    header: 20
                }
            })
        );
    }

    #[test]
    fn incomplete_packet() {
        let buf = [
            0x45, 0x00, // Version (4), IHL (5 -> 20 bytes), DSCP/ECN (0)
            0x00, 0x1E, // Total Length: 12 bytes
            0x00, 0x01, // Identification: 1
            0x40, 0x00, // Flags: Don't Fragment (DF=1), Fragment Offset: 0
            0x40, 0x11, // TTL: 64, Protocol: 17 Udp
            0xB6, 0xAA, // Header Checksum
            0xC0, 0x00, 0x02, 0x01, // Source IP: 192.0.2.1 (TEST-NET-1)
            0xC0, 0x00, 0x02, 0x02, // Destination IP: 192.0.2.2 (TEST-NET-1)
            0xDE, 0xAD, 0xBE, 0xEF, // 4 Option bytes
        ]
        .as_slice();

        let packet = Ipv4Packet::parse(buf);
        assert_eq!(
            packet,
            Err(ParseError::Incomplete {
                offset: 20,
                needed: 10,
                available: 4
            })
        );
    }
}
