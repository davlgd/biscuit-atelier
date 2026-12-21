#![no_std]
#![forbid(unsafe_code)]
//! Allocation-free station shared by the device and scripted hosts.

use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use biscuit_embedded::{
    Decision, Policy, Predicate as P, Query, Request, Root,
    Term::{Bool, Str},
    Workspace, verify,
};
use core::fmt::{self, Write};
use zeroize::Zeroizing;

const HISTORY: usize = 20;
const MAX_IDS: usize = 16;
pub const BLOB: usize = 2 + 64 * MAX_IDS;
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
    op: &'static str,
    status: &'static str,
    prefix: Option<[u8; 8]>,
    reading: Option<i32>,
    usb: bool,
    failed: bool,
}

pub struct Station {
    name: &'static str,
    root: [u8; 32],
    records: [u8; BLOB],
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

impl Station {
    /// Missing records are represented by [1,0]. Any unreadable blob latches a fault.
    pub fn new(name: u8, root: [u8; 32], blob: &[u8]) -> Option<Self> {
        let name = match name {
            b'A' => "A",
            b'B' => "B",
            _ => return None,
        };
        let mut records = [0; BLOB];
        records[0] = 1;
        let valid = matches!(blob,[1,n,ids @ ..] if usize::from(*n)<=MAX_IDS && ids.len()==64*usize::from(*n));
        if valid {
            records[..blob.len()].copy_from_slice(blob);
        }
        Some(Self {
            name,
            root,
            records,
            fault: !valid,
            deadline: 0,
            samples: 0,
            last: 0,
            history: [Event::default(); HISTORY],
            next: 0,
        })
    }

    fn contains(&self, id: &[u8; 64]) -> bool {
        self.records[2..]
            .as_chunks::<64>()
            .0
            .iter()
            .take(self.records[1] as usize)
            .any(|saved| saved == id)
    }

    fn remember(&mut self, id: &[u8; 64], hw: &mut impl Hardware) -> &'static str {
        if self.contains(id) {
            return "duplicate";
        }
        let i = self.records[1] as usize;
        if i >= MAX_IDS {
            return "full";
        }
        let mut next = self.records;
        next[1] += 1;
        let end = 2 + 64 * (i + 1);
        next[end - 64..end].copy_from_slice(id);
        if !hw.save(&next[..end]) {
            self.fault = true;
            return "storage";
        }
        self.records = next;
        "stored"
    }

    fn act(&mut self, e: &mut Event, text: &[u8], hw: &mut impl Hardware) -> &'static str {
        match e.op {
            "info" => return "ready",
            "clear" if text == b"CLEAR" => {
                if !hw.save(&[1, 0]) {
                    self.fault = true;
                    return "storage";
                }
                self.records[1..].fill(0);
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
        let Ok(v) = verify(&raw[..n], Root::new(&self.root), &[], &mut scratch[..]) else {
            return "invalid";
        };
        if !v.is_sealed()
            || !(1..=6).contains(&v.block_count())
            || (0..v.block_count()).any(|i| v.external_key(i).is_some())
        {
            return "invalid";
        }
        let Some(id) = v.revocation_ids().last() else {
            return "invalid";
        };
        e.prefix = id[..8].try_into().ok();
        if e.op == "revoke" {
            return self.remember(id, hw);
        }
        e.peak = RAW + SCRATCH;
        if v.revocation_ids().any(|id| self.contains(id)) {
            e.us = hw.now().saturating_sub(start);
            return "revoked";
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
            self.records[1],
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
                r#"{}{{"age":{},"via":"{}","op":"{}","status":"{}","ref":""#,
                comma,
                now.saturating_sub(e.at) / 1000,
                if e.usb { "USB" } else { "HTTP" },
                e.op,
                e.status
            )?;
            if let Some(prefix) = e.prefix {
                for b in prefix {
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
                r#"{{"station":"{}","status":"{}","temp":{},"last":{},"count":{},"window":{},"us":{},"peak":{},"#,
                r#""failed":{},"stack":{},"heap":{},"entries":{},"stage":0,"resource":0,"fault":{}}}"#
            ),
            self.name,
            e.status,
            e.reading.unwrap_or(0),
            if show { self.last } else { 0 },
            if show { self.samples } else { 0 },
            self.deadline.saturating_sub(e.at) / 1000,
            e.us,
            e.peak,
            e.failed as u8,
            e.stack,
            hw.heap(),
            if usb { self.records[1] } else { 0 },
            self.fault as u8
        );
        if result.is_ok() { out.used } else { 0 }
    }
}

#[cfg(test)]
mod tests;
