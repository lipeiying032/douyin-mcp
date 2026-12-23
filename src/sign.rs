//! Douyin a_bogus signing and query encoding, ported from the published
//! format documented by evil0ctal/Douyin_TikTok_Download_API (Apache-2.0).

const S3: &[u8; 64] = b"ckdp1h4ZKsUB80/Mfvw36XIgR25+WQAlEi7NLboqYTOPuzmFjJnryx9HVGDaStCe";
const S4: &[u8; 64] = b"Dkdpgh2ZmsQB80/MfvV36XI1R45-WUAlEixNLwoqYTOPuzKFjJnry79HbGcaStCe";
const FIELD_ORDER: &[usize] = &[
    34, 44, 56, 61, 73, 29, 70, 45, 35, 49, 38, 66, 51, 68, 28, 48, 64, 47,
    30, 71, 26, 55, 31, 69, 59, 40, 62, 63, 27, 72, 41, 74, 57, 52, 42, 39,
    33, 67, 53, 43, 65, 46, 36, 24, 60, 32, 79, 80, 84, 85,
];
const FORTNIGHT_EPOCH_MS: u64 = 1_721_836_800_000;

/// SM3 (GM/T 0004-2012), provided by the RustCrypto `sm3` crate.
pub fn sm3(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sm3::Sm3::new();
    h.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// The SDK's slightly modified RC4 (descending S-box, multiplicative schedule).
fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for i in 0..256 {
        s[255 - i] = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j * s[i] as usize + j + key[i % key.len()] as usize) % 256;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0usize, 0usize);
    for &byte in data {
        i = (i + 1) % 256;
        j = (j + s[i] as usize) % 256;
        s.swap(i, j);
        out.push(byte ^ s[(s[i] as usize + s[j] as usize) % 256]);
    }
    out
}

fn base64(data: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let block = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for shift in [18, 12, 6, 0].iter().take(chunk.len() + 1) {
            out.push(alphabet[((block >> shift) & 63) as usize] as char);
        }
    }
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

/// JS `charCodeAt`/UTF-16-like byte expansion used by the signer.
fn js_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        if unit & 0xff00 != 0 {
            out.push((unit >> 8) as u8);
        }
        out.push((unit & 0xff) as u8);
    }
    out
}

fn digest(input: &str) -> [u8; 32] {
    let mut with_salt = input.as_bytes().to_vec();
    with_salt.extend_from_slice(b"dhzx");
    sm3(&sm3(&with_salt))
}

fn user_agent_digest(ua: &str) -> [u8; 32] {
    let raw = js_bytes(ua.trim());
    let sealed = rc4(&[0, 1, 14], &raw);
    sm3(base64(&sealed, S3).as_bytes())
}

fn canary(digest: &[u8; 32], offset: usize, sentinel: u8, fallback: u8) -> u8 {
    digest[offset..]
        .iter()
        .copied()
        .find(|&b| b != sentinel)
        .unwrap_or(fallback)
}

fn put_le(fields: &mut [u8; 86], start: usize, value: u64, count: usize) {
    for i in 0..count {
        fields[start + i] = ((value >> (8 * i)) & 0xff) as u8;
    }
}

/// Small non-cryptographic PRNG; a_bogus randomness is decorative.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn f64(&mut self) -> f64 {
        (self.next() >> 11) as f64 / 9007199254740992.0
    }
}

fn header_noise(ua: &str, rng: &mut Rng) -> u8 {
    let low = ua.to_ascii_lowercase();
    let base = if low.contains("edg") {
        125
    } else if low.contains("huawei") {
        170
    } else if low.contains("firefox") {
        40
    } else if low.contains("chrome") {
        0
    } else if low.contains("safari") {
        81
    } else {
        210
    };
    (base + (rng.f64() * 40.0) as u32) as u8
}

fn probe_noise(rng: &mut Rng) -> u8 {
    let v = (rng.f64() * 240.0) as u32;
    if v > 109 {
        (v + v % 2 + 1) as u8
    } else {
        v as u8
    }
}

fn tripwire_noise(rng: &mut Rng) -> u8 {
    (((rng.f64() * 255.0) as u32 & 0x4d) | 0xb2) as u8
}

fn mask_pair(pair: [u8; 2], rng: &mut Rng, low: Option<u8>, high: Option<u8>) -> [u8; 4] {
    let noise = rng.next() & 0xffff;
    let low = low.unwrap_or((noise & 0xff) as u8);
    let high = high.unwrap_or(((noise >> 8) & 0xff) as u8);
    [
        (low & 0xaa) | (pair[0] & 0x55),
        (low & 0x55) | (pair[0] & 0xaa),
        (high & 0xaa) | (pair[1] & 0x55),
        (high & 0x55) | (pair[1] & 0xaa),
    ]
}

fn expand_noise(body: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for group in body.chunks(3) {
        if group.len() < 3 {
            out.push(group[0]);
            if group.len() > 1 && group[1] != 0 {
                out.push(group[1]);
            }
            continue;
        }
        let noise = ((rng.f64() * 1000.0) as u32 & 0xff) as u8;
        out.push((noise & 0x91) | (group[0] & 0x6e));
        out.push((noise & 0x42) | (group[1] & 0xbd));
        out.push((noise & 0x2c) | (group[2] & 0xd3));
        out.push((group[0] & 0x91) | (group[1] & 0x42) | (group[2] & 0x2c));
    }
    out
}

const BROWSER_INFO: &str = "1920|947|1920|1032|1920|1032|1920|1080|Win32";
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

/// Generate a_bogus for a percent-encoded query, without the `a_bogus` pair.
pub fn a_bogus(query: &str, user_agent: &str, now_ms: u64) -> String {
    let seed = now_ms ^ std::process::id() as u64;
    a_bogus_seeded(query, user_agent, now_ms, seed)
}

pub fn a_bogus_seeded(query: &str, user_agent: &str, now_ms: u64, seed: u64) -> String {
    let mut rng = Rng::new(seed);
    if now_ms < FORTNIGHT_EPOCH_MS {
        return String::new();
    }
    let mut fields = [0u8; 86];
    fields[24] = 41;
    fields[26] = ((now_ms - FORTNIGHT_EPOCH_MS) / (14 * 24 * 3600 * 1000)) as u8;
    fields[27] = 6;
    fields[28] = 3;
    fields[35] = 1;
    fields[38] = 0x21;
    fields[66] = 3;

    let info = js_bytes(BROWSER_INFO);
    let tail = js_bytes(&format!("{},", (now_ms + 3) & 0xff));
    fields[79] = info.len() as u8;
    fields[80] = (info.len() >> 8) as u8;
    fields[84] = tail.len() as u8;
    fields[85] = (tail.len() >> 8) as u8;

    put_le(&mut fields, 29, now_ms, 6);
    put_le(&mut fields, 44, 14, 4);
    put_le(&mut fields, 60, now_ms - 1, 6);
    put_le(&mut fields, 67, 6241, 4);
    put_le(&mut fields, 71, 6383, 4);

    let qd = digest(query);
    let bd = digest("");
    let ud = user_agent_digest(user_agent);
    fields[48] = qd[9]; fields[49] = qd[18]; fields[51] = canary(&qd, 11, 3, 12);
    fields[52] = bd[10]; fields[53] = bd[19]; fields[55] = canary(&bd, 8, 4, 9);
    fields[56] = ud[11]; fields[57] = ud[21]; fields[59] = canary(&ud, 12, 5, 13);

    let mut version = mask_pair([1, 0], &mut rng, None, None).to_vec();
    let probe = probe_noise(&mut rng);
    let tripwire = tripwire_noise(&mut rng);
    version.extend_from_slice(&mask_pair([1, 0], &mut rng, Some(probe), Some(tripwire)));

    let mut checksum = 0u8;
    for b in &version {
        checksum ^= b;
    }
    for &i in FIELD_ORDER {
        checksum ^= fields[i];
    }

    let mut body = Vec::with_capacity(102);
    for &i in FIELD_ORDER {
        body.push(fields[i]);
    }
    body.extend_from_slice(&info);
    body.extend_from_slice(&tail);
    body.push(checksum);

    let hdr_noise = header_noise(user_agent, &mut rng);
    let header = mask_pair([3, 82], &mut rng, None, Some(hdr_noise));
    let frame = expand_noise(&body, &mut rng);
    let mut sealed_input = version;
    sealed_input.extend_from_slice(&frame);
    let sealed = rc4(&[0xd3], &sealed_input);
    let mut final_bytes = header.to_vec();
    final_bytes.extend_from_slice(&sealed);
    base64(&final_bytes, S4)
}

fn form_escape(text: &str) -> String {
    let mut out = String::new();
    for b in text.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn form_urlencode(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_escape(k), form_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sm3_vectors() {
        let abc = sm3(b"abc");
        assert_eq!(
            abc.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        let long = sm3(b"abcd".repeat(16).as_slice());
        assert_eq!(
            long.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    #[test]
    fn encoding_and_ids() {
        let pairs = vec![("k".into(), "a b*~+=中".into())];
        assert_eq!(
            form_urlencode(&pairs),
            "k=a+b%2A~%2B%3D%E4%B8%AD"
        );
    }

    #[test]
    fn bogus_is_stable_for_fixed_inputs() {
        let a = a_bogus_seeded("aid=6383&aweme_id=123", USER_AGENT, 1_797_404_000_000, 7);
        let b = a_bogus_seeded("aid=6383&aweme_id=123", USER_AGENT, 1_797_404_000_000, 7);
        let c = a_bogus_seeded("aid=6383&aweme_id=124", USER_AGENT, 1_797_404_000_000, 7);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.len() >= 180 && a.ends_with('=') || a.len() >= 180);
        assert!(a.bytes().all(|b| S4.contains(&b) || b == b'='));
    }
}
