use super::*;

struct Test;
impl Hardware for Test {
    fn now(&self) -> u64 {
        0
    }
    fn save(&mut self, data: &[u8]) -> bool {
        data == [2, 0]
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
        let mut s = Station::new(b'A', [0; KEY_BYTES], bytes).unwrap();
        assert!(s.fault);
        let mut reply = [0; 384];
        s.run(b"clear", b"CLEAR", false, &mut reply, &mut Test);
        assert!(s.fault);
        s.run(b"clear", b"CLEAR", true, &mut reply, &mut Test);
        assert!(!s.fault);
        assert_eq!(s.records.count(), 0);
    }
}
#[test]
fn v1_blob_uses_full_identifiers() {
    let mut blob = [1; 2 + 16 * 64];
    blob[1] = 16;
    *blob.last_mut().unwrap() = 2;
    let s = Station::new(b'B', [0; KEY_BYTES], &blob).unwrap();
    assert!(!s.fault);
    let mut ids = [&[][..]; 16];
    let actual = s.records.matching(0, &mut ids).unwrap();
    assert_eq!(actual.len(), 16);
    assert_eq!(actual[0], &[1; 64]);
    assert_eq!(actual[15][63], 2);
    assert_eq!(s.records.bytes()[0], 2);
    assert!(Station::new(b'C', [0; KEY_BYTES], &blob).is_none());
}
#[test]
fn invalid_inputs_have_no_reference_or_reading() {
    let mut s = Station::new(b'A', [0; KEY_BYTES], &[1, 0]).unwrap();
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
        assert!(e.reference.is_none() && e.reading.is_none());
    }
    assert_eq!(s.run(b"activity", b"", true, &mut [0; 1], &mut Test), 0);
    assert_eq!(s.run(b"clear", b"CLEAR", true, &mut [0; 383], &mut Test), 0);
}

#[test]
fn mixed_records_roundtrip() {
    let mut db = Records::empty();
    for (tag, n) in [(0, 64), (1, 72), (2, 104)] {
        db.append(tag, &[1; 104][..n]).unwrap();
    }
    let blob = db.bytes();
    let copy = Records::decode(blob).unwrap();
    assert_eq!(copy.bytes(), blob);
    for i in 0..blob.len() {
        assert!(Records::decode(&blob[..i]).is_none());
    }
    for bad in [&[2, 0, 1][..], &[2, 1, 3, 64], &[2, 1, 1, 0], &[2, 17]] {
        assert!(Records::decode(bad).is_none());
    }
    let mut ids = [&[][..]; 16];
    assert_eq!(copy.matching(2, &mut ids).unwrap(), &[&[1; 104][..]]);
    for _ in 3..16 {
        db.append(2, &[1; 104]).unwrap();
    }
    assert!(db.append(0, &[2; 64]).is_none());
}
