use crate::cursor::*;
use crate::error::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtherType {
    Ipv4,
    Ipv6,
    Arp,
    Other(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetFrame<'a> {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    ether_type: EtherType,
    payload: &'a [u8],
}

impl<'a> EthernetFrame<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        let mut cursor = Cursor::new(buf);

        let dst_mac = Self::read_mac(&mut cursor)?;
        let src_mac = Self::read_mac(&mut cursor)?;

        let raw_ethertype = cursor.read_u16_be()?;
        let payload = cursor.read_slice(cursor.get_remaining())?;

        let ether_type = match raw_ethertype {
            0x0800 => EtherType::Ipv4,
            0x86DD => EtherType::Ipv6,
            0x0806 => EtherType::Arp,
            _ => EtherType::Other(raw_ethertype),
        };

        Ok(Self {
            dst_mac,
            src_mac,
            ether_type,
            payload,
        })
    }

    pub fn read_mac(cursor: &mut Cursor) -> Result<[u8; 6], ParseError> {
        let raw = cursor.read_slice(6)?;
        let mut mac = [0u8; 6];
        mac.copy_from_slice(raw);
        Ok(mac)
    }

    pub fn get_dst_mac(&self) -> [u8; 6] {
        self.dst_mac
    }

    pub fn get_src_mac(&self) -> [u8; 6] {
        self.src_mac
    }

    pub fn get_ether_type(&self) -> EtherType {
        self.ether_type
    }

    pub fn get_payload(&self) -> &'a [u8] {
        self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_ipv4_frame() {
        let buffer = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
            0xDE, 0xAD, 0xBE, 0xEF,
        ]
        .as_slice();

        let frame = EthernetFrame::parse(buffer).unwrap();

        assert_eq!(frame.get_dst_mac(), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

        assert_eq!(frame.get_src_mac(), [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        assert_eq!(frame.get_ether_type(), EtherType::Ipv4);

        assert_eq!(frame.get_payload(), [0xDE, 0xAD, 0xBE, 0xEF].as_slice());
    }

    #[test]
    fn valid_arp_frame() {
        let buffer = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x06,
        ]
        .as_slice();

        let frame = EthernetFrame::parse(buffer).unwrap();

        assert_eq!(frame.get_dst_mac(), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

        assert_eq!(frame.get_src_mac(), [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        assert_eq!(frame.get_ether_type(), EtherType::Arp);

        assert_eq!(frame.get_payload(), [].as_slice());
    }

    #[test]
    fn valid_ipv6_frame() {
        let buffer = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x86, 0xDD,
        ]
        .as_slice();

        let frame = EthernetFrame::parse(buffer).unwrap();

        assert_eq!(frame.get_dst_mac(), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

        assert_eq!(frame.get_src_mac(), [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        assert_eq!(frame.get_ether_type(), EtherType::Ipv6);

        assert_eq!(frame.get_payload(), [].as_slice());
    }

    #[test]
    fn valid_other_frame() {
        let buffer = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
        ]
        .as_slice();

        let frame = EthernetFrame::parse(buffer).unwrap();

        assert_eq!(frame.get_dst_mac(), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

        assert_eq!(frame.get_src_mac(), [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        assert_eq!(frame.get_ether_type(), EtherType::Other(0xFFFF));

        assert_eq!(frame.get_payload(), [].as_slice());
    }

    #[test]
    fn incomplete_frame() {
        let buffer = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00].as_slice();

        let frame = EthernetFrame::parse(buffer);

        assert_eq!(
            frame,
            Err(ParseError::Incomplete {
                offset: 6,
                needed: 6,
                available: 4
            })
        )
    }
}
