use super::*;

struct Test;
impl Hardware for Test {
    fn now(&self) -> u64 {
        0
    }
    fn save(&mut self, data: &[u8]) -> bool {
        data == [1, 0]
    }
    fn read(&self) -> Option<i32> {
        panic!("unexpected sensor access")
    }
    fn signal(&self, _: Light) {}
    fn stack(&self) -> u32 {
        0
    }
    fn heap(&self) -> u32 {
        0
    }
}
#[test]
fn storage_fault_requires_usb_recovery() {
    for bytes in [
        &[][..],
        &[1],
        &[0, 0],
        &[1, 0, 0],
        &[1, 1],
        &[1, 17],
        &[1; BLOB + 1],
    ] {
        let mut s = Station::new(b'A', [0; 32], bytes).unwrap();
        assert!(s.fault);
        let mut reply = [0; 384];
        s.run(b"clear", b"CLEAR", false, &mut reply, &mut Test);
        assert!(s.fault);
        s.run(b"clear", b"CLEAR", true, &mut reply, &mut Test);
        assert!(!s.fault);
        assert_eq!(s.records[1], 0);
    }
}
#[test]
fn v1_blob_uses_full_identifiers() {
    let mut blob = [1; BLOB];
    blob[1] = 16;
    blob[BLOB - 1] = 2;
    let s = Station::new(b'B', [0; 32], &blob).unwrap();
    assert!(!s.fault);
    assert!(s.contains(&[1; 64]));
    let mut id = [1; 64];
    id[63] = 2;
    assert!(s.contains(&id));
    id[63] = 3;
    assert!(!s.contains(&id));
    assert!(Station::new(b'C', [0; 32], &blob).is_none());
}
#[test]
fn invalid_inputs_have_no_reference_or_reading() {
    let mut s = Station::new(b'A', [0; 32], &[1, 0]).unwrap();
    for input in [
        &[][..],
        b"bad!",
        b"AA=",
        b"AB==",
        &[b'A'; 2048],
        &[b'A'; 2049],
    ] {
        assert_ne!(s.run(b"read", input, false, &mut [0; 384], &mut Test), 0);
        let e = &s.history[s.next - 1];
        assert_eq!(e.status, "invalid");
        assert!(e.prefix.is_none() && e.reading.is_none());
    }
    assert_eq!(s.run(b"activity", b"", true, &mut [0; 1], &mut Test), 0);
    assert_eq!(s.run(b"clear", b"CLEAR", true, &mut [0; 383], &mut Test), 0);
}
