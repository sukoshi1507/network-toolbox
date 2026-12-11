//! Classic pcap files, readable by Wireshark.

use std::io::{self, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub secs: i64,
    pub micros: u32,
    /// Length on the wire; `data` may be shorter when the capture truncated it.
    pub original_len: u32,
    pub data: Vec<u8>,
}

const LINKTYPE_ETHERNET: u32 = 1;
const SNAPLEN: u32 = 65535;

pub fn write<'a>(out: impl Write, frames: impl IntoIterator<Item = &'a Frame>) -> io::Result<()> {
    let mut out = io::BufWriter::new(out);
    out.write_all(&0xA1B2_C3D4u32.to_le_bytes())?;
    out.write_all(&2u16.to_le_bytes())?; // major
    out.write_all(&4u16.to_le_bytes())?; // minor
    out.write_all(&0i32.to_le_bytes())?; // time zone
    out.write_all(&0u32.to_le_bytes())?; // accuracy
    out.write_all(&SNAPLEN.to_le_bytes())?;
    out.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
    for f in frames {
        let secs = u32::try_from(f.secs.max(0)).unwrap_or(u32::MAX);
        let included = u32::try_from(f.data.len()).unwrap_or(u32::MAX).min(SNAPLEN);
        out.write_all(&secs.to_le_bytes())?;
        out.write_all(&f.micros.min(999_999).to_le_bytes())?;
        out.write_all(&included.to_le_bytes())?;
        out.write_all(&f.original_len.max(included).to_le_bytes())?;
        out.write_all(&f.data[..included as usize])?;
    }
    out.flush()
}
