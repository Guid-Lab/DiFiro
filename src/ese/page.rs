//! SR-02, part one: database pages, their tags and nodes, and the page
//! checksums (old XOR format and the newer ECC format). Every accessor
//! checks its bounds and answers `None` instead of reading past the page.
//!
//! Format source: Microsoft Extensible-Storage-Engine, commit
//! 7030fe7407615160e54d152e4ef704eede2fdd7e (MIT licence), read
//! 2026-12-18: dev/ese/src/inc/cpage.hxx (PGHDR, PGHDR2, TAG, page
//! flags), dev/ese/src/inc/node.hxx (node flags, key counts),
//! dev/ese/src/ese/_osu/checksumu.cxx and
//! dev/ese/src/checksum/checksum_amd64.cxx (ChecksumOldFormatSlowly,
//! ChecksumNewFormatSlowly, LongChecksumFromShortChecksum, block sizes).
//! The algorithms were rewritten from the description; no code was copied.
use super::{checksum_old, u16_at, u32_at, u64_at};

/// PGHDR, every page.
pub const HEADER_SMALL: usize = 40;
/// PGHDR2, pages of 16 and 32 KiB.
pub const HEADER_LARGE: usize = 80;
/// Pages up to this size use the small tag format.
pub const SMALL_MAX: usize = 8192;

pub const ROOT: u32 = 0x1;
pub const LEAF: u32 = 0x2;
pub const PARENT_OF_LEAF: u32 = 0x4;
pub const EMPTY: u32 = 0x8;
pub const SPACE_TREE: u32 = 0x20;
pub const INDEX: u32 = 0x40;
pub const LONG_VALUE: u32 = 0x80;
pub const NEW_RECORD_FORMAT: u32 = 0x800;
pub const NEW_CHECKSUM_FORMAT: u32 = 0x2000;

pub const NODE_VERSIONED: u8 = 0x1;
pub const NODE_DELETED: u8 = 0x2;
pub const NODE_COMPRESSED: u8 = 0x4;
const KEY_MASK: u16 = 0x1fff;

#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub b: &'a [u8],
}

/// One node: tag flags, the length of the key prefix shared with tag 0,
/// the key suffix stored here and the data after it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Node<'a> {
    pub flags: u8,
    pub prefix: usize,
    pub key: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Page<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Page { b }
    }
    pub fn large(&self) -> bool {
        self.b.len() > SMALL_MAX
    }
    pub fn header_len(&self) -> usize {
        if self.large() {
            HEADER_LARGE
        } else {
            HEADER_SMALL
        }
    }
    fn sound(&self) -> bool {
        self.b.len() >= HEADER_LARGE
    }
    pub fn prev(&self) -> u32 {
        u32_at(self.b, 16)
    }
    pub fn next(&self) -> u32 {
        u32_at(self.b, 20)
    }
    pub fn objid(&self) -> u32 {
        u32_at(self.b, 24)
    }
    pub fn flags(&self) -> u32 {
        u32_at(self.b, 36)
    }
    pub fn tag_count(&self) -> usize {
        (u16_at(self.b, 34) & 0x0fff) as usize
    }
    /// Page number kept in PGHDR2 of large pages.
    pub fn stored_pgno(&self) -> Option<u32> {
        self.large().then(|| u32_at(self.b, 64))
    }

    /// Line of tag `i`: its bytes and its flags.
    pub fn tag(&self, i: usize) -> Option<(&'a [u8], u8)> {
        if !self.sound() || i >= self.tag_count() {
            return None;
        }
        let end = self.b.len();
        let tags_at = end.checked_sub(4 * self.tag_count())?;
        let hdr = self.header_len();
        if tags_at < hdr {
            return None;
        }
        let t = end - 4 * (i + 1);
        let (cb_raw, ib_raw) = (u16_at(self.b, t), u16_at(self.b, t + 2));
        let mask = if self.large() { 0x7fff } else { 0x1fff };
        let (cb, ib) = ((cb_raw & mask) as usize, (ib_raw & mask) as usize);
        let start = hdr + ib;
        let line = self.b.get(start..start.checked_add(cb)?)?;
        if start + cb > tags_at {
            return None;
        }
        let flags = if self.large() {
            if cb >= 2 {
                (u16_at(line, 0) >> 13) as u8
            } else {
                0
            }
        } else {
            (ib_raw >> 13) as u8
        };
        Some((line, flags))
    }

    /// Node of tag `i` (tag 0 is the page's external header, not a node).
    pub fn node(&self, i: usize) -> Option<Node<'a>> {
        let (line, flags) = self.tag(i)?;
        let (prefix, at) = if flags & NODE_COMPRESSED != 0 {
            if line.len() < 4 {
                return None;
            }
            ((u16_at(line, 0) & KEY_MASK) as usize, 2)
        } else {
            (0, 0)
        };
        if line.len() < at + 2 {
            return None;
        }
        let suffix = (u16_at(line, at) & KEY_MASK) as usize;
        let key_at = at + 2;
        let key = line.get(key_at..key_at + suffix)?;
        Some(Node {
            flags,
            prefix,
            key,
            data: &line[key_at + suffix..],
        })
    }
}

/// Result of a page checksum check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Ok,
    /// Every byte zero: a page never written.
    Unused,
    Bad,
}

impl Check {
    pub fn name(self) -> &'static str {
        match self {
            Check::Ok => "ok",
            Check::Unused => "unused",
            Check::Bad => "bad",
        }
    }
}

fn parity_mask(x: u32) -> u32 {
    if x.count_ones() & 1 == 1 { u32::MAX } else { 0 }
}

/// ChecksumNewFormatSlowly: an ECC over one block and the XOR of its
/// words mixed with the page number. In the header block the first eight
/// bytes (the stored checksum) do not count.
pub fn checksum_new(block: &[u8], pgno: u32, header_block: bool) -> u64 {
    let words: Vec<u32> = block
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect();
    let (mut p, mut p0, mut p1, mut p2, mut p3) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut idxp: u32 = 0xff80_0000;
    for (row, t) in words.as_chunks::<4>().0.iter().enumerate() {
        let (t0, t1) = if header_block && row == 0 {
            (0, 0)
        } else {
            (t[0], t[1])
        };
        let (t2, t3) = (t[2], t[3]);
        p0 ^= t0;
        p1 ^= t1;
        p2 ^= t2;
        p3 ^= t3;
        p ^= idxp & parity_mask(t0 ^ t1 ^ t2 ^ t3);
        idxp = idxp.wrapping_add(0xff80_0080);
    }
    p |= 0x0040_0000 & parity_mask(p0 ^ p1);
    p |= 0x0000_0040 & parity_mask(p2 ^ p3);
    let (r0, r1) = (p0 ^ p2, p1 ^ p3);
    p |= 0x0020_0000 & parity_mask(r0);
    p |= 0x0000_0020 & parity_mask(r1);
    let r2 = r0 ^ r1;
    let mut r = 0u32;
    let mut idxr: u32 = 0xffff_0000;
    for i in 0..32 {
        if r2 & (1 << i) != 0 {
            r ^= idxr;
        }
        idxr = idxr.wrapping_add(0xffff_0001);
    }
    let mask = (block.len() as u32).wrapping_shl(19).wrapping_sub(1);
    let ecc = (p & 0xffe0_ffe0 & mask) | (r & 0x001f_001f);
    ((ecc as u64) << 32) | (r2 ^ pgno) as u64
}

/// Old format: the page number above the XOR of every word but the first.
pub fn checksum_old_page(b: &[u8], pgno: u32) -> u64 {
    ((pgno as u64) << 32) | checksum_old(b) as u64
}

/// Block size of the new format (CbBlockSize): the whole page up to
/// 8 KiB, four blocks in pages of 16 and 32 KiB.
fn block_size(page: usize) -> usize {
    if page <= SMALL_MAX { page } else { page / 4 }
}

/// Checks the checksums of database page `pgno` (the header and its shadow
/// are pages -1 and 0 of the file and are checked by the header reader).
pub fn verify(b: &[u8], pgno: u32) -> Check {
    if b.len() < HEADER_LARGE || !b.len().is_multiple_of(16) {
        return Check::Bad;
    }
    if b.iter().all(|&x| x == 0) {
        return Check::Unused;
    }
    let pg = Page::new(b);
    if pg.flags() & NEW_CHECKSUM_FORMAT == 0 {
        return if u64_at(b, 0) == checksum_old_page(b, pgno) {
            Check::Ok
        } else {
            Check::Bad
        };
    }
    let size = block_size(b.len());
    for (i, block) in b.chunks(size).enumerate() {
        let want = checksum_new(block, pgno, i == 0);
        let stored = match i {
            0 => u64_at(b, 0),
            1..=3 => u64_at(b, 40 + 8 * (i - 1)),
            _ => return Check::Bad,
        };
        if want != stored {
            return Check::Bad;
        }
    }
    if pg.stored_pgno().is_some_and(|p| p != pgno) {
        return Check::Bad;
    }
    Check::Ok
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic pages assembled from the format description.
    use super::*;

    /// Line of a node: optional prefix count, suffix count, suffix, data.
    pub fn line(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut l = (key.len() as u16).to_le_bytes().to_vec();
        l.extend(key);
        l.extend(data);
        l
    }

    /// A page of `size` bytes with tag 0 empty and one tag per line.
    /// `node_flags` go into the tag (small) or the line (large).
    pub fn page(
        size: usize,
        pgno: u32,
        objid: u32,
        flags: u32,
        lines: &[(Vec<u8>, u8)],
        new_format: bool,
    ) -> Vec<u8> {
        page_with(size, pgno, objid, flags, &[], lines, new_format)
    }

    /// Line of a node that takes the first `prefix` bytes of its key from
    /// the external header of the page.
    pub fn short(prefix: u16, key: &[u8], data: &[u8]) -> Vec<u8> {
        [&prefix.to_le_bytes()[..], &line(key, data)].concat()
    }

    /// The same page with `head` as its external header (tag 0).
    pub fn page_with(
        size: usize,
        pgno: u32,
        objid: u32,
        flags: u32,
        head: &[u8],
        lines: &[(Vec<u8>, u8)],
        new_format: bool,
    ) -> Vec<u8> {
        let mut b = vec![0u8; size];
        let large = size > SMALL_MAX;
        let hdr = if large { HEADER_LARGE } else { HEADER_SMALL };
        let flags = if new_format {
            flags | NEW_CHECKSUM_FORMAT
        } else {
            flags
        };
        b[24..28].copy_from_slice(&objid.to_le_bytes());
        b[36..40].copy_from_slice(&flags.to_le_bytes());
        let n = lines.len() + 1;
        b[34..36].copy_from_slice(&(n as u16).to_le_bytes());
        let mut ib = head.len();
        b[hdr..hdr + ib].copy_from_slice(head);
        let put_tag = |b: &mut [u8], i: usize, cb: usize, ib: usize, f: u8| {
            let t = size - 4 * (i + 1);
            let ibv = if large {
                ib as u16
            } else {
                ib as u16 | (f as u16) << 13
            };
            b[t..t + 2].copy_from_slice(&(cb as u16).to_le_bytes());
            b[t + 2..t + 4].copy_from_slice(&ibv.to_le_bytes());
        };
        put_tag(&mut b, 0, head.len(), 0, 0);
        for (i, (l, f)) in lines.iter().enumerate() {
            let mut l = l.clone();
            if large && l.len() >= 2 {
                let v = u16_at(&l, 0) | (*f as u16) << 13;
                l[..2].copy_from_slice(&v.to_le_bytes());
            }
            b[hdr + ib..hdr + ib + l.len()].copy_from_slice(&l);
            put_tag(&mut b, i + 1, l.len(), ib, *f);
            ib += l.len();
        }
        b[32..34].copy_from_slice(&(ib as u16).to_le_bytes());
        if large {
            b[64..68].copy_from_slice(&pgno.to_le_bytes());
        }
        seal(&mut b, pgno);
        b
    }

    pub fn seal(b: &mut [u8], pgno: u32) {
        if Page::new(b).flags() & NEW_CHECKSUM_FORMAT == 0 {
            b[4..8].copy_from_slice(&pgno.to_le_bytes());
            let c = checksum_old(b);
            b[..4].copy_from_slice(&c.to_le_bytes());
            return;
        }
        let size = block_size(b.len());
        for i in (1..b.len() / size).rev() {
            let c = checksum_new(&b[i * size..(i + 1) * size], pgno, false);
            b[40 + 8 * (i - 1)..48 + 8 * (i - 1)].copy_from_slice(&c.to_le_bytes());
        }
        let c = checksum_new(&b[..size], pgno, true);
        b[..8].copy_from_slice(&c.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn tags_and_nodes_small_and_large() {
        for size in [4096, 8192, 16384, 32768] {
            let lines = vec![
                (line(b"k1", b"data-1"), 0),
                (line(b"k2", b""), NODE_DELETED),
                (line(b"", b"x"), NODE_VERSIONED),
            ];
            let b = page(size, 9, 5, LEAF | ROOT, &lines, size > 4096);
            let p = Page::new(&b);
            assert_eq!(p.tag_count(), 4);
            assert_eq!(p.objid(), 5);
            assert_eq!(p.flags() & (LEAF | ROOT), LEAF | ROOT);
            let n = p.node(1).unwrap();
            assert_eq!((n.key, n.data, n.flags), (&b"k1"[..], &b"data-1"[..], 0));
            assert_eq!(p.node(2).unwrap().flags, NODE_DELETED, "{size}");
            assert_eq!(p.node(3).unwrap().data, b"x");
            assert!(p.node(4).is_none());
            assert_eq!(verify(&b, 9), Check::Ok, "{size}");
            assert_eq!(verify(&b, 10), Check::Bad, "{size}: page number counts");
        }
    }

    #[test]
    fn compressed_key_keeps_prefix_count() {
        let mut l = 3u16.to_le_bytes().to_vec();
        l.extend(line(b"ab", b"zz"));
        let b = page(4096, 4, 2, LEAF, &[(l, NODE_COMPRESSED)], false);
        let n = Page::new(&b).node(1).unwrap();
        assert_eq!((n.prefix, n.key, n.data), (3, &b"ab"[..], &b"zz"[..]));
    }

    #[test]
    fn tags_outside_the_page_are_refused() {
        let mut b = page(4096, 4, 2, LEAF, &[(line(b"k", b"v"), 0)], false);
        // Tag 1 points past the tag array.
        let t = 4096 - 8;
        b[t..t + 2].copy_from_slice(&0x0400u16.to_le_bytes());
        b[t + 2..t + 4].copy_from_slice(&0x0f00u16.to_le_bytes());
        assert!(Page::new(&b).tag(1).is_none());
        // Suffix count longer than the line.
        let b = page(4096, 4, 2, LEAF, &[(vec![9, 0, 1], 0)], false);
        assert!(Page::new(&b).node(1).is_none());
        // Tag count larger than the page can hold.
        let mut b = page(4096, 4, 2, LEAF, &[], false);
        b[34..36].copy_from_slice(&0x0fffu16.to_le_bytes());
        assert!(Page::new(&b).tag(0).is_none());
        assert!(Page::new(&[0u8; 20]).tag(0).is_none());
    }

    #[test]
    fn checksums_catch_one_flipped_bit() {
        for (size, new) in [(4096, false), (4096, true), (8192, true), (32768, true)] {
            let b = page(size, 77, 3, LEAF, &[(line(b"k", b"v"), 0)], new);
            assert_eq!(verify(&b, 77), Check::Ok);
            for at in [9, 100, size / 2, size - 1] {
                let mut c = b.clone();
                c[at] ^= 0x10;
                assert_eq!(verify(&c, 77), Check::Bad, "{size} {new} {at}");
            }
        }
        assert_eq!(verify(&[0u8; 4096], 1), Check::Unused);
        assert_eq!(verify(&[1u8; 50], 1), Check::Bad);
    }

    #[test]
    fn new_checksum_ignores_its_own_field_only() {
        let mut b = vec![0x5au8; 4096];
        let c = checksum_new(&b, 1, true);
        // Two different words: equal ones would cancel in the XOR sums.
        b[..8].copy_from_slice(&[1, 2, 3, 4, 0xf0, 0, 0, 9]);
        assert_eq!(checksum_new(&b, 1, true), c);
        assert_ne!(checksum_new(&b, 1, false), c);
        assert_ne!(checksum_new(&b, 2, true), c);
    }
}
