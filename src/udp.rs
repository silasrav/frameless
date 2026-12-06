use crate::cursor::*;
use crate::error::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    src_port: u16,
    dst_port: u16,
    length: u16,
    checksum: u16,
    payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        let mut cursor = Cursor::new(buf);
        let src_port = cursor.read_u16_be()?;
        let dst_port = cursor.read_u16_be()?;
        let length = cursor.read_u16_be()?;
        if length < 8 {
            return Err(ParseError::Malformed {
                layer: Layer::Udp,
                offset: 4,
                reason: InvalidReason::TotalLengthTooSmall {
                    total: length,
                    header: 8,
                },
            });
        }
        let checksum = cursor.read_u16_be()?;
        let payload = cursor.read_slice((length as usize) - 8)?;

        Ok(Self {
            src_port,
            dst_port,
            length,
            checksum,
            payload,
        })
    }

    pub fn src_port(&self) -> u16 {
        self.src_port
    }

    pub fn dst_port(&self) -> u16 {
        self.dst_port
    }

    pub fn length(&self) -> u16 {
        self.length
    }

    pub fn checksum(&self) -> u16 {
        self.checksum
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_udp_datagram() {
        let buf: &[u8] = [
            0xD4, 0x31, // Source Port: 54321
            0x1F, 0x90, // Destination Port: 8080
            0x00, 0x0D, // Length: 13 bytes (8-byte header + 5-byte payload)
            0x00, 0x00, // Checksum: 0x0000 (optional in IPv4)
            0x68, 0x65, 0x6C, 0x6C, 0x6F, // Payload: "hello"
        ]
        .as_slice();

        let datagram = UdpDatagram::parse(buf).unwrap();
        let src_port = datagram.src_port();
        let dst_port = datagram.dst_port();
        let length = datagram.length();
        let checksum = datagram.checksum();
        let payload = datagram.payload();

        assert_eq!(src_port, 54321);
        assert_eq!(dst_port, 8080);
        assert_eq!(length, 13);
        assert_eq!(checksum, 0);
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn valid_empty_datagram() {
        let buf: &[u8] = [
            0xD4, 0x31, // Source Port: 54321
            0x1F, 0x90, // Destination Port: 8080
            0x00, 0x08, // Length: 8 bytes (8-byte header)
            0x00, 0x00, // Checksum: 0x0000 (optional in IPv4)
            0x00, 0x00, 0x00, 0x00, // Payload: empty but trailing bytes
        ]
        .as_slice();

        let datagram = UdpDatagram::parse(buf).unwrap();
        let src_port = datagram.src_port();
        let dst_port = datagram.dst_port();
        let length = datagram.length();
        let checksum = datagram.checksum();
        let payload = datagram.payload();

        assert_eq!(src_port, 54321);
        assert_eq!(dst_port, 8080);
        assert_eq!(length, 8);
        assert_eq!(checksum, 0);
        assert_eq!(payload, [].as_slice());
    }

    #[test]
    fn invalid_short_datagram() {
        let buf: &[u8] = [
            0xD4, 0x31, // Source Port: 54321
            0x1F, 0x90, // Destination Port: 8080
            0x00, 0x04, // Length: 8 bytes (8-byte header)
            0x00,
        ]
        .as_slice();

        let datagram = UdpDatagram::parse(buf);

        assert_eq!(
            datagram,
            Err(ParseError::Malformed {
                layer: Layer::Udp,
                offset: 4,
                reason: InvalidReason::TotalLengthTooSmall {
                    total: 4,
                    header: 8
                }
            })
        );
    }

    #[test]
    fn invalid_incomplete_datagram() {
        let buf: &[u8] = [
            0xD4, 0x31, // Source Port: 54321
            0x1F, 0x90, // Destination Port: 8080
            0x00, 0x10, // Length: 16 bytes (8-byte header)
            0x00, 0x00, // Checksum: 0
            0xBE, 0xEF, // Payload
        ]
        .as_slice();

        let datagram = UdpDatagram::parse(buf);

        assert_eq!(
            datagram,
            Err(ParseError::Incomplete {
                offset: 8,
                needed: 8,
                available: 2
            })
        );
    }
}
