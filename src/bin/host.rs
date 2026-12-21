//! Scripted peripherals for the two-station walkthrough.
use atelier_station::{Hardware, Light, Station};
use std::io::{self, BufRead, Write};

#[derive(Default)]
struct Script {
    tick: u64,
    persisted: Vec<u8>,
    fail: bool,
    offline: bool,
}
impl Hardware for Script {
    fn now(&self) -> u64 {
        self.tick
    }
    fn save(&mut self, data: &[u8]) -> bool {
        if self.fail {
            return false;
        }
        self.persisted = data.to_vec();
        true
    }
    fn read(&self) -> Option<i32> {
        (!self.offline).then_some(234)
    }
    fn signal(&self, _: Light) {}
    fn stack(&self) -> u32 {
        0
    }
    fn heap(&self) -> u32 {
        0
    }
}
fn main() -> io::Result<()> {
    let name = std::env::args().nth(1).unwrap().as_bytes()[0];
    let mut roots = Vec::new();
    for (name, len) in [
        ("public.bin", 32),
        ("public-p256.bin", 33),
        ("public-p384.bin", 49),
    ] {
        let key = std::fs::read(format!("build/atelier/{name}"))?;
        assert_eq!(key.len(), len);
        roots.extend(key);
    }
    let key = roots.try_into().unwrap();
    let mut hw = Script {
        persisted: vec![1, 0],
        ..Default::default()
    };
    let mut station = Station::new(name, key, &hw.persisted).unwrap();
    let mut stdout = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        match line.as_str() {
            "DUMP" => {
                for b in &hw.persisted {
                    write!(stdout, "{b:02x}")?;
                }
                writeln!(stdout)?;
                stdout.flush()?;
            }
            s if s.starts_with("LOAD ") => {
                let hex = &s[5..];
                assert!(hex.is_ascii() && hex.len().is_multiple_of(2));
                hw.persisted = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
            }
            "REBOOT" => {
                hw = Script {
                    persisted: hw.persisted,
                    ..Default::default()
                };
                station = Station::new(name, key, &hw.persisted).unwrap();
            }
            "SENSOR" => hw.offline = !hw.offline,
            "EXPIRE" => hw.tick += 30_000_000,
            "FAIL" => hw.fail = true,
            _ => {
                let (op, text) = line.split_once(' ').unwrap();
                let mut reply = [0; 4096];
                let n = station.run(
                    op.strip_prefix('+').unwrap_or(op).as_bytes(),
                    text.as_bytes(),
                    op.starts_with('+'),
                    &mut reply,
                    &mut hw,
                );
                assert_ne!(n, 0);
                stdout.write_all(&reply[..n])?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}
