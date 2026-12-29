//! CRED-02. Plain header of a DPAPI blob (CryptProtectData output).
//!
//! Read without any key: provider GUID, master key version and GUID, flags,
//! description, algorithm identifiers and the sizes of the variable parts.
//! Salt, HMAC keys, encrypted data and signature are skipped by length and
//! never copied into the result; nothing here can decrypt.
//!
//! Microsoft does not publish the layout. The field order was checked with
//! the public description in impacket (`DPAPI_BLOB`, impacket/dpapi.py), no
//! code was copied. Algorithm numbers are ALG_ID of wincrypt.h.
use serde::Serialize;

/// df9d8cd0-1501-11d1-8c7a-00c04fc297eb, the default DPAPI provider, as
/// stored (little-endian GUID).
pub const PROVIDER: [u8; 16] = [
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
];
/// Longest description accepted, in bytes.
const DESCRIPTION_LIMIT: usize = 4096;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Algorithm {
    /// ALG_ID, for example 0x6610.
    pub id: String,
    /// None for a number this reader does not know.
    pub name: Option<&'static str>,
    /// Length in bits as stored in the blob.
    pub bits: u32,
}

/// The plain header. Sizes only for salt, keys, data and signature.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Header {
    pub offset: usize,
    pub version: u32,
    pub provider: String,
    pub master_key_version: u32,
    pub master_key_guid: String,
    pub flags: String,
    pub description: Option<String>,
    pub encryption: Algorithm,
    pub hash: Algorithm,
    pub salt_bytes: usize,
    pub hmac_key_bytes: usize,
    pub hmac2_key_bytes: usize,
    pub encrypted_bytes: usize,
    pub signature_bytes: usize,
    /// Bytes of the whole blob, header included.
    pub blob_bytes: usize,
}

pub fn problem_text(code: &str) -> &'static str {
    match code {
        "dpapi_not_found" => "no DPAPI header",
        "dpapi_version" => "unknown DPAPI blob version",
        "dpapi_provider" => "provider GUID other than DPAPI",
        "dpapi_truncated" => "DPAPI blob truncated",
        "dpapi_description" => "invalid DPAPI blob description",
        _ => "unknown DPAPI header problem",
    }
}

/// Stored GUID (little-endian first three fields) as text.
pub fn guid(b: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// ALG_ID names of wincrypt.h that DPAPI is known to use.
fn algorithm_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x6601 => "DES",
        0x6603 => "3DES",
        0x660e => "AES-128",
        0x660f => "AES-192",
        0x6610 => "AES-256",
        0x6801 => "RC4",
        0x8003 => "MD5",
        0x8004 => "SHA-1",
        0x8009 => "HMAC",
        0x800c => "SHA-256",
        0x800d => "SHA-384",
        0x800e => "SHA-512",
        _ => return None,
    })
}

struct Cursor<'a>(&'a [u8], usize);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.1.checked_add(n).ok_or("dpapi_truncated")?;
        let part = self.0.get(self.1..end).ok_or("dpapi_truncated")?;
        self.1 = end;
        Ok(part)
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn guid(&mut self) -> Result<[u8; 16], &'static str> {
        Ok(self.take(16)?.try_into().expect("16 bytes"))
    }
    /// A length and that many bytes, skipped: only the length comes back.
    fn skip(&mut self) -> Result<usize, &'static str> {
        let n = self.u32()? as usize;
        self.take(n)?;
        Ok(n)
    }
}

/// Offset of the first blob head (version 1 + provider) in `b`.
pub fn find(b: &[u8]) -> Option<usize> {
    b.windows(20)
        .position(|w| w[..4] == [1, 0, 0, 0] && w[4..] == PROVIDER)
}

/// Read the plain header of the blob that starts at `offset`.
pub fn parse(bytes: &[u8], offset: usize) -> Result<Header, &'static str> {
    let mut c = Cursor(bytes, offset);
    let version = c.u32()?;
    if version != 1 {
        return Err("dpapi_version");
    }
    let provider = c.guid()?;
    if provider != PROVIDER {
        return Err("dpapi_provider");
    }
    let master_key_version = c.u32()?;
    let master_key = c.guid()?;
    let flags = c.u32()?;
    let n = c.u32()? as usize;
    if !n.is_multiple_of(2) || n > DESCRIPTION_LIMIT {
        return Err("dpapi_description");
    }
    let units: Vec<u16> = c
        .take(n)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    let text = String::from_utf16(&units).map_err(|_| "dpapi_description")?;
    let text = text.trim_end_matches('\0');
    let algorithm = |c: &mut Cursor| -> Result<Algorithm, &'static str> {
        let (id, bits) = (c.u32()?, c.u32()?);
        Ok(Algorithm {
            id: format!("0x{id:04x}"),
            name: algorithm_name(id),
            bits,
        })
    };
    let encryption = algorithm(&mut c)?;
    let salt_bytes = c.skip()?;
    let hmac_key_bytes = c.skip()?;
    let hash = algorithm(&mut c)?;
    let hmac2_key_bytes = c.skip()?;
    let encrypted_bytes = c.skip()?;
    let signature_bytes = c.skip()?;
    Ok(Header {
        offset,
        version,
        provider: guid(&provider),
        master_key_version,
        master_key_guid: guid(&master_key),
        flags: format!("0x{flags:08x}"),
        description: (!text.is_empty()).then(|| text.to_owned()),
        encryption,
        hash,
        salt_bytes,
        hmac_key_bytes,
        hmac2_key_bytes,
        encrypted_bytes,
        signature_bytes,
        blob_bytes: c.1 - offset,
    })
}

#[cfg(test)]
pub(crate) mod sample {
    use super::PROVIDER;

    pub const CANARY: &[u8] = b"KANAREK-DPAPI-NIE-POKAZUJ";
    pub const MASTER: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xcd, 0xab, 0x01, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80,
    ];

    /// A synthetic blob: the canary stands in salt, data and signature.
    pub fn blob(description: &str) -> Vec<u8> {
        let mut b = vec![1, 0, 0, 0];
        b.extend(PROVIDER);
        b.extend(1u32.to_le_bytes());
        b.extend(MASTER);
        b.extend(0x2000_0000u32.to_le_bytes());
        let d: Vec<u8> = description
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let part = |v: &[u8]| {
            let mut p = (v.len() as u32).to_le_bytes().to_vec();
            p.extend(v);
            p
        };
        b.extend(part(&d));
        b.extend(0x6610u32.to_le_bytes());
        b.extend(256u32.to_le_bytes());
        b.extend(part(CANARY));
        b.extend(part(b""));
        b.extend(0x800eu32.to_le_bytes());
        b.extend(512u32.to_le_bytes());
        b.extend(part(CANARY));
        b.extend(part(CANARY));
        b.extend(part(CANARY));
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_header_is_read_and_canary_stays_out() {
        let mut b = vec![0xaa; 12];
        b.extend(sample::blob("Próba DiFiro"));
        let at = find(&b).unwrap();
        assert_eq!(at, 12);
        let h = parse(&b, at).unwrap();
        assert_eq!(h.version, 1);
        assert_eq!(h.provider, "df9d8cd0-1501-11d1-8c7a-00c04fc297eb");
        assert_eq!(h.master_key_guid, "12345678-abcd-ef01-1020-304050607080");
        assert_eq!(h.description.as_deref(), Some("Próba DiFiro"));
        assert_eq!(
            (h.encryption.name, h.encryption.bits),
            (Some("AES-256"), 256)
        );
        assert_eq!((h.hash.name, h.hash.bits), (Some("SHA-512"), 512));
        assert_eq!(h.encrypted_bytes, sample::CANARY.len());
        assert_eq!(h.blob_bytes, b.len() - 12);
        let json = serde_json::to_string(&h).unwrap();
        assert!(!json.contains("KANAREK"), "{json}");
        let list = format!("{:?}", sample::CANARY);
        assert!(
            !json
                .replace(' ', "")
                .contains(&list[1..20].replace(' ', ""))
        );
    }

    #[test]
    fn every_truncation_is_refused() {
        let b = sample::blob("x");
        for n in 0..b.len() {
            assert!(parse(&b[..n], 0).is_err(), "{n}");
        }
        assert!(parse(&b, usize::MAX).is_err());
    }

    #[test]
    fn damaged_fields_are_named() {
        let good = sample::blob("x");
        let mut b = good.clone();
        b[0] = 2;
        assert_eq!(parse(&b, 0), Err("dpapi_version"));
        let mut b = good.clone();
        b[4] ^= 1;
        assert_eq!(parse(&b, 0), Err("dpapi_provider"));
        assert_eq!(find(&b), None);
        let mut b = good.clone();
        b[44] = 3;
        assert_eq!(parse(&b, 0), Err("dpapi_description"));
        let mut b = good.clone();
        b[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse(&b, 0), Err("dpapi_description"));
        let mut b = good;
        let at = 48 + 4;
        b[at..at + 4].copy_from_slice(&0x7777u32.to_le_bytes());
        let h = parse(&b, 0).unwrap();
        assert_eq!(
            (h.encryption.id.as_str(), h.encryption.name),
            ("0x7777", None)
        );
    }
}
