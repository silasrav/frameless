use crate::error::*;

pub struct Cursor<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    pub fn get_offset(&self) -> usize {
        self.offset
    }

    pub fn get_remaining(&self) -> usize {
        self.buf.len() - self.offset
    }

    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CursorError> {
        let end: usize = match self.offset.checked_add(len) {
            Some(end) => end,
            None => {
                return Err(CursorError::OffsetOverflow {
                    offset: self.offset,
                    len,
                });
            }
        };
        let buffer = match self.buf.get(self.offset..end) {
            Some(buffer) => buffer,
            _ => {
                return Err(CursorError::UnexpectedEOF {
                    offset: self.get_offset(),
                    needed: len,
                    available: self.get_remaining(),
                });
            }
        };
        self.offset = end;
        Ok(buffer)
    }

    pub fn read_u8(&mut self) -> Result<u8, CursorError> {
        let byte = self.read_slice(1)?;
        Ok(byte[0])
    }

    pub fn read_u16_be(&mut self) -> Result<u16, CursorError> {
        let bytes = self.read_slice(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn read_u32_be(&mut self) -> Result<u32, CursorError> {
        let bytes = self.read_slice(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn skip(&mut self, len: usize) -> Result<(), CursorError> {
        self.read_slice(len)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn happy_path() {
        let buffer: &[u8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0xff].as_slice();
        let mut cursor: Cursor = Cursor::new(buffer);
        let test_u8 = cursor.read_u8();
        let test_u16_be = cursor.read_u16_be();
        let test_skip = cursor.skip(1);
        let test_offset = cursor.get_offset();
        let test_remaining = cursor.get_remaining();
        let test_u32_be = cursor.read_u32_be();

        assert_eq!(test_u8, Ok(0x01));
        assert_eq!(test_u16_be, Ok(0x0203));
        assert_eq!(test_skip, Ok(()));
        assert_eq!(test_offset, 4);
        assert_eq!(test_remaining, 4);
        assert_eq!(test_u32_be, Ok(0x050610ff));
    }

    #[test]
    fn truncated_read() {
        let buffer: &[u8] = [0x01, 0x02, 0x03].as_slice();
        let mut cursor: Cursor = Cursor::new(buffer);
        let test_u16_be = cursor.read_u16_be();
        let test_unexpected_eof = cursor.read_u16_be();
        let test_offset = cursor.get_offset();

        assert_eq!(test_u16_be, Ok(0x0102));
        assert_eq!(
            test_unexpected_eof,
            Err(CursorError::UnexpectedEOF {
                offset: 2,
                needed: 2,
                available: 1
            })
        );
        assert_eq!(test_offset, 2);
    }

    #[test]
    fn arithmetic_overflow() {
        let buffer: &[u8] = [0x01, 0x02, 0x03].as_slice();
        let mut cursor: Cursor = Cursor::new(buffer);
        let test_u8 = cursor.read_u8();
        let test_overflow = cursor.read_slice(usize::MAX);
        let test_offset = cursor.get_offset();

        assert_eq!(test_u8, Ok(0x01));
        assert_eq!(
            test_overflow,
            Err(CursorError::OffsetOverflow {
                offset: 1,
                len: usize::MAX
            })
        );
        assert_eq!(test_offset, 1);
    }

    #[test]
    fn zero_length_read() {
        let buffer: &[u8] = [0x01, 0x02, 0x03, 0x04].as_slice();
        let mut cursor: Cursor = Cursor::new(buffer);
        let test_u32_be = cursor.read_u32_be();
        let test_remaining = cursor.get_remaining();
        let test_empty_slice = cursor.read_slice(0);

        assert_eq!(test_u32_be, Ok(0x01020304));
        assert_eq!(test_remaining, 0);
        assert_eq!(test_empty_slice, Ok([].as_slice()));
    }
}
