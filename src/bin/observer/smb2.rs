//! Enough SMB2/3 to be a modern Windows file server up to the point of refusing
//! the login: negotiate, NTLM challenge, "logon failure". The reward is the NTLM
//! authenticate message, in which the client names its account, domain and machine.
//!
//! The password proof in that message (the NTLM response) is never read or kept.
use crate::persona::{find, u16_at, u32_at, Context, Next};

const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const MORE_PROCESSING: u32 = 0xc000_0016;
const LOGON_FAILURE: u32 = 0xc000_006d;
const SIGNATURE: &[u8] = b"NTLMSSP\0";
const NTLM_OID: [u8; 12] = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// SPNEGO offer listing NTLM as the only mechanism.
const OFFER: [u8; 18] = [0x60, 0x1c, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x12, 0x30, 0x10, 0xa0, 0x0e, 0x30, 0x0c];

/// Windows time: 100 ns intervals since 1601.
pub fn windows_time(unix_seconds: u64) -> [u8; 8] {
    ((unix_seconds + 11_644_473_600) * 10_000_000).to_le_bytes()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// DER tag, length and contents.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

/// Wrap a response body in NetBIOS framing and an SMB2 header answering `request`.
fn frame(request: Option<&[u8]>, command: u16, status: u32, session: u64, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&((64 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(b"\xfeSMB\x40\0");
    out.extend_from_slice(request.map_or(&[0, 0], |r| &r[6..8])); // credit charge
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&command.to_le_bytes());
    out.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0, 0, 0]); // one credit, response flag, no next command
    out.extend_from_slice(request.map_or(&[0; 8], |r| &r[24..32])); // message id
    out.extend_from_slice(request.map_or(&[0; 4], |r| &r[32..36])); // process id
    out.extend_from_slice(&[0; 4]); // tree id
    out.extend_from_slice(&session.to_le_bytes());
    out.extend_from_slice(&[0; 16]); // signature
    out.extend_from_slice(body);
}

pub fn negotiate_response(request: Option<&[u8]>, dialect: u16, encrypt: bool, cx: &Context, out: &mut Vec<u8>) {
    let modern = dialect == 0x0311;
    let mut token = OFFER.to_vec();
    token.extend_from_slice(&NTLM_OID);
    let mut body = vec![65, 0, 1, 0]; // structure size; signing enabled
    body.extend_from_slice(&dialect.to_le_bytes());
    body.extend_from_slice(&[if modern { 1 + u8::from(encrypt) } else { 0 }, 0]); // negotiate context count
    body.extend_from_slice(&cx.constant(b"server guid")[..16]);
    body.extend_from_slice(&(if dialect == 0x0202 { 1u32 } else { 7 }).to_le_bytes()); // DFS, leasing, large MTU
    for _ in 0..3 {
        body.extend_from_slice(&(if dialect == 0x0202 { 65_536u32 } else { 8_388_608 }).to_le_bytes());
    }
    body.extend_from_slice(&windows_time(cx.unix_seconds));
    body.extend_from_slice(&[0; 8]); // start time: modern Windows sends zero
    body.extend_from_slice(&128u16.to_le_bytes()); // token offset from the header
    body.extend_from_slice(&(token.len() as u16).to_le_bytes());
    let context_at = (128 + token.len()).next_multiple_of(8);
    body.extend_from_slice(&(if modern { context_at as u32 } else { 0 }).to_le_bytes());
    body.extend_from_slice(&token);
    if modern {
        body.resize(context_at - 64, 0);
        // Pre-authentication integrity: SHA-512 with a 32-byte salt.
        body.extend_from_slice(&[1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]);
        body.extend_from_slice(&cx.secret(b"salt"));
        if encrypt {
            // Pad to eight bytes, then encryption: AES-128-GCM.
            body.extend_from_slice(&[0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0]);
        }
    }
    frame(request, NEGOTIATE, 0, 0, &body, out);
}

fn ntlm_challenge(cx: &Context) -> Vec<u8> {
    let host = cx.host.to_ascii_uppercase();
    let name = utf16(&host);
    let mut info = Vec::new();
    for (id, value) in [(2u16, name.clone()), (1, name.clone()), (4, utf16(cx.host)), (3, utf16(cx.host)), (7, windows_time(cx.unix_seconds).to_vec()), (0, vec![])] {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(value.len() as u16).to_le_bytes());
        info.extend_from_slice(&value);
    }
    let mut m = SIGNATURE.to_vec();
    m.extend_from_slice(&2u32.to_le_bytes());
    let field = |m: &mut Vec<u8>, length: usize, at: usize| {
        m.extend_from_slice(&(length as u16).to_le_bytes());
        m.extend_from_slice(&(length as u16).to_le_bytes());
        m.extend_from_slice(&(at as u32).to_le_bytes());
    };
    field(&mut m, name.len(), 56);
    m.extend_from_slice(&0xe28a_8215u32.to_le_bytes()); // unicode, NTLMv2, target info, 128-bit
    m.extend_from_slice(&cx.nonce.to_le_bytes());
    m.extend_from_slice(&[0; 8]);
    field(&mut m, info.len(), 56 + name.len());
    m.extend_from_slice(&[10, 0, 0x63, 0x45, 0, 0, 0, 15]); // Windows 10.0 build 17763 (Server 2019)
    m.extend_from_slice(&name);
    m.extend_from_slice(&info);
    m
}

/// Answer one SMB2 message (`data` includes the 4-byte NetBIOS header).
pub fn reply(data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let Some(request) = data.get(4..).filter(|r| r.len() >= 68 && r.starts_with(b"\xfeSMB")) else { return Next::Close };
    match u16_at(request, 12) {
        Some(NEGOTIATE) => {
            let count = u16_at(request, 66).unwrap_or(0).min(16) as usize;
            // The newest dialect both sides know, as a real server picks.
            let best = (0..count).filter_map(|i| u16_at(request, 100 + i * 2)).filter(|d| [0x0202, 0x0210, 0x0300, 0x0302, 0x0311].contains(d)).max();
            let Some(dialect) = best else { return Next::Close };
            // Context type 2 is encryption; answer it only if it was asked for.
            let mut at = u32_at(request, 92).unwrap_or(0) as usize;
            let mut encrypt = false;
            for _ in 0..u16_at(request, 96).unwrap_or(0).min(8) {
                encrypt |= u16_at(request, at) == Some(2);
                let Some(length) = u16_at(request, at.saturating_add(2)) else { break };
                at = (at + 8 + length as usize).next_multiple_of(8);
            }
            negotiate_response(Some(request), dialect, encrypt, cx, out);
            Next::Stay
        }
        Some(SESSION_SETUP) => {
            let kind = find(request, SIGNATURE).and_then(|at| u32_at(request, at + 8));
            if kind != Some(1) {
                frame(Some(request), SESSION_SETUP, LOGON_FAILURE, 0, &[9, 0, 0, 0, 0, 0, 0, 0, 0], out);
                return Next::Stay;
            }
            let mut token = ntlm_challenge(cx);
            let bare = u16_at(request, 76).and_then(|at| request.get(at as usize..)).is_some_and(|t| t.starts_with(SIGNATURE));
            if !bare {
                let mut fields = der(0xa0, &der(0x0a, &[1])); // accept-incomplete
                fields.extend(der(0xa1, &NTLM_OID));
                fields.extend(der(0xa2, &der(0x04, &token)));
                token = der(0xa1, &der(0x30, &fields));
            }
            let mut body = vec![9, 0, 0, 0, 72, 0];
            body.extend_from_slice(&(token.len() as u16).to_le_bytes());
            body.extend_from_slice(&token);
            frame(Some(request), SESSION_SETUP, MORE_PROCESSING, cx.nonce | 1, &body, out);
            Next::Stay
        }
        _ => Next::Close,
    }
}

/// Account, domain and machine from an NTLM authenticate message, if `data` holds one.
pub fn ntlm_identity(data: &[u8]) -> Option<[String; 3]> {
    let message = &data[find(data, SIGNATURE)?..];
    if u32_at(message, 8)? != 3 {
        return None;
    }
    let unicode = u32_at(message, 60)? & 1 != 0;
    let field = |at: usize| -> Option<String> {
        let length = (u16_at(message, at)? as usize).min(512);
        let start = u32_at(message, at + 4)? as usize;
        let raw = message.get(start..start.checked_add(length)?)?;
        Some(if unicode { crate::persona::from_utf16(raw) } else { String::from_utf8_lossy(raw).into_owned() })
    };
    Some([field(36)?, field(28)?, field(44)?])
}
