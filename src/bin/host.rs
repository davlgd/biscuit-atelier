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
    let key = std::fs::read("build/atelier/public.bin")?
        .try_into()
        .unwrap();
    let mut hw = Script {
        persisted: vec![1, 0],
        ..Default::default()
    };
    let mut station = Station::new(name, key, &hw.persisted).unwrap();
    let mut stdout = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        match line.as_str() {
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
