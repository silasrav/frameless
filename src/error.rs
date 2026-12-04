#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Ethernet,
    IPv4,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorError {
    UnexpectedEOF {
        offset: usize,
        needed: usize,
        available: usize,
    },
    OffsetOverflow {
        offset: usize,
        len: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Incomplete {
        offset: usize,
        needed: usize,
        available: usize,
    },
    InvalidInput {
        offset: usize,
        len: usize,
    },
    Malformed {
        layer: Layer,
        offset: usize,
        reason: InvalidReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    UnsupportedVersion(u8),
    InvalidHeaderLength(u8),
    TotalLengthTooSmall { total: u16, header: usize },
}

impl From<CursorError> for ParseError {
    fn from(err: CursorError) -> Self {
        match err {
            CursorError::UnexpectedEOF {
                offset,
                needed,
                available,
            } => ParseError::Incomplete {
                offset,
                needed,
                available,
            },

            CursorError::OffsetOverflow { offset, len } => ParseError::InvalidInput { offset, len },
        }
    }
}
