#![no_std]
#![forbid(unsafe_code)]
//! Allocation-free station shared by the device and scripted hosts.

use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use biscuit_embedded::{
    Algorithms, Decision, Error, Policy, Predicate as P, PublicKey, Query, Request,
    Term::{Bool, Str},
    Trust, Verified, Workspace, verify_with,
};
use core::fmt::{self, Write};
use zeroize::Zeroizing;

const HISTORY: usize = 20;
mod records;
pub use records::BLOB;
use records::Records;
pub const KEY_BYTES: usize = 32 + 33 + 49;
const RAW: usize = 1536;
const SCRATCH: usize = RAW + 256;

pub trait Hardware {
    fn now(&self) -> u64;
    fn save(&mut self, data: &[u8]) -> bool;
    fn read(&self) -> Option<i32>;
    fn signal(&self, light: Light);
    fn stack(&self) -> u32;
    fn heap(&self) -> u32;
}

#[repr(u8)]
pub enum Light {
    Red,
    Green,
    Blue,
    Purple,
}

#[derive(Clone, Copy, Default)]
struct Event {
    at: u64,
    us: u64,
    stack: u32,
    peak: usize,
    alg: &'static str,
    op: &'static str,
    status: &'static str,
    reference: Option<[u8; 8]>,
    reading: Option<i32>,
    usb: bool,
    failed: bool,
}

pub struct Station {
    name: &'static str,
    roots: [u8; KEY_BYTES],
    records: Records,
    fault: bool,
    deadline: u64,
    samples: u32,
    last: i32,
    history: [Event; HISTORY],
    next: usize,
}

struct Buffer<'a> {
    out: &'a mut [u8],
    used: usize,
}
impl Write for Buffer<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let dst = self
            .out
            .get_mut(self.used..)
            .and_then(|b| b.get_mut(..s.len()))
            .ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.used += s.len();
        Ok(())
    }
}

struct Authenticated<'a> {
    token: Verified<'a, &'a [u8]>,
    tag: u8,
    alg: &'static str,
    blocked: bool,
}

impl Station {
    /// Missing records are represented by [1,0]. Any unreadable blob latches a fault.
    pub fn new(name: u8, roots: [u8; KEY_BYTES], blob: &[u8]) -> Option<Self> {
        let name = match name {
            b'A' => "A",
            b'B' => "B",
            _ => return None,
        };
        let records = Records::decode(blob);
        Some(Self {
            name,
            roots,
            records: records.unwrap_or_else(Records::empty),
            fault: records.is_none(),
            deadline: 0,
            samples: 0,
            last: 0,
            history: [Event::default(); HISTORY],
            next: 0,
        })
    }

    fn remember(&mut self, tag: u8, id: &[u8], hw: &mut impl Hardware) -> &'static str {
        let mut next = self.records;
        if next.append(tag, id).is_none() {
            return "full";
        }
        if !hw.save(next.bytes()) {
            self.fault = true;
            return "storage";
        }
        self.records = next;
        "stored"
    }

    // Only the envelope selects a candidate. Every accepted chain has a
    // single permitted algorithm, a configured root, no root id and no tiers.
    #[inline(never)]
    fn authenticate<'a>(&self, raw: &'a [u8], scratch: &mut [u8]) -> Option<Authenticated<'a>> {
        let (ed, rest) = self.roots.split_first_chunk::<32>()?;
        let (small, big) = rest.split_first_chunk::<33>()?;
        let suites = [
            (0, "ed25519", PublicKey::Ed25519(ed), Algorithms::ED25519),
            (1, "p256", PublicKey::P256(small), Algorithms::P256),
            (
                2,
                "p384",
                PublicKey::P384(big.try_into().ok()?),
                Algorithms::P384,
            ),
        ];
        for (tag, alg, key, allowed) in suites {
            let trust = Trust {
                key,
                allowed,
                id: None,
                min_signature_version: 0,
                external: Algorithms::NONE,
            };
            let mut ids = [&[][..]; 16];
            let revoked = self.records.matching(tag, &mut ids)?;
            let (token, blocked) = match verify_with(raw, trust, revoked, scratch) {
                Ok(token) => (token, false),
                Err(Error::Algorithm) => continue,
                // Early revocation may precede the final signature. Verify
                // the entire chain before publishing even a display reference.
                Err(Error::Revoked) => (verify_with(raw, trust, &[], scratch).ok()?, true),
                Err(_) => return None,
            };
            if !token.is_sealed() || !(1..=6).contains(&token.block_count()) {
                return None;
            }
            return Some(Authenticated {
                token,
                tag,
                alg,
                blocked,
            });
        }
        None
    }

    fn act(&mut self, e: &mut Event, text: &[u8], hw: &mut impl Hardware) -> &'static str {
        match e.op {
            "info" => return "ready",
            "clear" if text == b"CLEAR" => {
                let empty = Records::empty();
                if !hw.save(empty.bytes()) {
                    self.fault = true;
                    return "storage";
                }
                self.records = empty;
                self.deadline = 0;
                self.fault = false;
                return "cleared";
            }
            _ if self.fault => return "storage",
            "read" | "record" | "open" | "revoke" => {}
            _ => return "invalid",
        }
        if text.is_empty() || text.len() > 2048 {
            return "invalid";
        }
        let mut raw = Zeroizing::new([0; RAW]);
        let decoder = if text.ends_with(b"=") {
            URL_SAFE
        } else {
            URL_SAFE_NO_PAD
        };
        let Ok(n) = decoder.decode_slice(text, &mut raw[..]) else {
            return "invalid";
        };
        let start = hw.now();
        let mut scratch = Zeroizing::new([0; SCRATCH]);
        // Require an authenticated final proof before exposing any ID or changing state.
        let Some(Authenticated {
            token: v,
            alg,
            tag,
            blocked,
        }) = self.authenticate(&raw[..n], &mut scratch[..])
        else {
            return "invalid";
        };
        let Some(id) = v.revocation_ids().last() else {
            return "invalid";
        };
        e.alg = alg;
        // Preserve Ed25519 display IDs and avoid shared DER headers.
        e.reference = if tag == 0 {
            id.first_chunk::<8>()
        } else {
            id.last_chunk::<8>()
        }
        .copied();
        e.peak = RAW + SCRATCH;
        if blocked || e.op == "revoke" {
            e.us = hw.now().saturating_sub(start);
            return match (blocked, e.op) {
                (true, "revoke") => "duplicate",
                (true, _) => "revoked",
                (false, _) => self.remember(tag, id, hw),
            };
        }
        let station = [Str(self.name)];
        let operation = [Str(e.op)];
        let window = [Str(if start < self.deadline {
            "open"
        } else {
            "closed"
        })];
        let saved = [Bool(self.samples != 0)];
        let facts = [
            P::new("station", &station),
            P::new("operation", &operation),
            P::new("window", &window),
            P::new("saved", &saved),
        ];
        let body = [P::new("right", &operation)];
        let queries = [Query::new(&body)];
        let policies = [Policy::allow(&queries)];
        e.peak += size_of::<Workspace>();
        let decision = Workspace::new().authorize(&v, &Request::new(&facts, &policies));
        let end = hw.now();
        e.us = end.saturating_sub(start);
        match decision {
            Ok(Decision::Allow { policy: 0 }) => {}
            Ok(Decision::FailedCheck { .. }) => {
                e.failed = true;
                return "deny";
            }
            Ok(_) => return "deny",
            Err(_) => return "error",
        }
        if e.op == "open" {
            let Some(deadline) = end.checked_add(30_000_000) else {
                return "error";
            };
            self.deadline = deadline;
        } else {
            let Some(reading) = hw.read() else {
                return "sensor";
            };
            if e.op == "record" {
                let Some(count) = self.samples.checked_add(1) else {
                    return "full";
                };
                self.samples = count;
                self.last = reading;
            }
            e.reading = Some(reading);
        }
        "allow"
    }

    fn activity(&self, now: u64, out: &mut Buffer<'_>) -> fmt::Result {
        write!(
            out,
            r#"{{"status":"activity","station":"{}","entries":{},"fault":{},"window":{},"events":["#,
            self.name,
            self.records.count(),
            self.fault as u8,
            self.deadline.saturating_sub(now) / 1000
        )?;
        let mut comma = "";
        for i in 0..HISTORY {
            let e = &self.history[(self.next + HISTORY - 1 - i) % HISTORY];
            if e.op.is_empty() {
                break;
            }
            write!(
                out,
                r#"{}{{"age":{},"via":"{}","op":"{}","status":"{}","alg":"{}","ref":""#,
                comma,
                now.saturating_sub(e.at) / 1000,
                if e.usb { "USB" } else { "HTTP" },
                e.op,
                e.status,
                e.alg
            )?;
            if let Some(reference) = e.reference {
                for b in reference {
                    write!(out, "{b:02x}")?;
                }
            }
            out.write_str("\",\"temp\":")?;
            if let Some(t) = e.reading {
                write!(out, "{t}")?;
            } else {
                out.write_str("null")?;
            }
            write!(
                out,
                r#","us":{},"peak":{},"stack":{}}}"#,
                e.us, e.peak, e.stack
            )?;
            comma = ",";
        }
        out.write_str("]}")
    }

    /// The caller provides 384 bytes, or 4096 for USB activity.
    /// A zero-length response is never permission to retry a write.
    pub fn run(
        &mut self,
        op: &[u8],
        text: &[u8],
        usb: bool,
        reply: &mut [u8],
        hw: &mut impl Hardware,
    ) -> usize {
        let mut out = Buffer {
            out: reply,
            used: 0,
        };
        if usb && op == b"activity" && text.is_empty() {
            return if self.activity(hw.now(), &mut out).is_ok() {
                out.used
            } else {
                0
            };
        }
        if out.out.len() < 384 {
            return 0;
        }
        let op = match op {
            b"info" if usb => "info",
            b"clear" if usb => "clear",
            b"revoke" if usb => "revoke",
            b"read" => "read",
            b"record" => "record",
            b"open" => "open",
            _ => "",
        };
        let mut e = Event {
            op,
            usb,
            ..Event::default()
        };
        e.status = self.act(&mut e, text, hw);
        if op != "info" {
            hw.signal(match e.status {
                "revoked" => Light::Purple,
                "allow" if op == "record" => Light::Blue,
                "allow" | "stored" | "cleared" => Light::Green,
                _ => Light::Red,
            });
        }
        e.at = hw.now();
        e.stack = hw.stack();
        if op != "info" && !op.is_empty() {
            self.history[self.next] = e;
            self.next = (self.next + 1) % HISTORY;
        }
        let show = e.reading.is_some();
        let result = write!(
            out,
            concat!(
                r#"{{"station":"{}","status":"{}","alg":"{}","temp":{},"last":{},"count":{},"window":{},"us":{},"peak":{},"#,
                r#""failed":{},"stack":{},"heap":{},"entries":{},"stage":0,"resource":0,"fault":{}}}"#
            ),
            self.name,
            e.status,
            e.alg,
            e.reading.unwrap_or(0),
            if show { self.last } else { 0 },
            if show { self.samples } else { 0 },
            self.deadline.saturating_sub(e.at) / 1000,
            e.us,
            e.peak,
            e.failed as u8,
            e.stack,
            hw.heap(),
            if usb { self.records.count() } else { 0 },
            self.fault as u8
        );
        if result.is_ok() { out.used } else { 0 }
    }
}

#[cfg(test)]
mod tests;
