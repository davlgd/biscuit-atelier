#![no_std]
//! Only this adapter crosses the ESP-IDF boundary.
use atelier_station::{BLOB, Hardware, Light, Station};
use core::{panic::PanicInfo, slice};

unsafe extern "C" {
    fn abort() -> !;
    fn clock_us() -> u64;
    fn stack_free() -> u32;
    fn heap_free() -> u32;
    fn temperature(out: *mut i32) -> bool;
    fn indicator(light: u8);
    fn save_blob(data: *const u8, len: usize) -> bool;
}
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    // ESP-IDF abort never returns. No unwinding across C.
    unsafe { abort() }
}
struct Device;
impl Hardware for Device {
    // Device methods run only inside the serialized request, after driver setup.
    fn now(&self) -> u64 {
        unsafe { clock_us() }
    }
    fn stack(&self) -> u32 {
        unsafe { stack_free() }
    }
    fn heap(&self) -> u32 {
        unsafe { heap_free() }
    }
    fn signal(&self, light: Light) {
        unsafe { indicator(light as u8) }
    }
    fn read(&self) -> Option<i32> {
        let mut value = 0;
        // The driver writes one int and retains no references.
        unsafe { temperature(&mut value) }.then_some(value)
    }
    fn save(&mut self, data: &[u8]) -> bool {
        // Synchronous NVS copy and commit, no pointer retained.
        unsafe { save_blob(data.as_ptr(), data.len()) }
    }
}

// Only the station worker initializes and accesses STATE, including for
// snapshots. No callback may re-enter the station.
static mut STATE: Option<Station> = None;

/// # Safety
/// Called once before any requests. Key points to 114 bytes and blob to len
/// initialized bytes, including a non-null pointer for a failed read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atelier_init(
    name: u8,
    key: *const [u8; atelier_station::KEY_BYTES],
    blob: *const u8,
    len: usize,
) -> bool {
    if key.is_null() || blob.is_null() || len > BLOB {
        return false;
    }
    let Some(s) = Station::new(name, unsafe { *key }, unsafe {
        slice::from_raw_parts(blob, len)
    }) else {
        return false;
    };
    unsafe {
        STATE = Some(s);
    }
    true
}

/// # Safety
/// The worker runs while the submitter holds gate. Arguments are disjoint initialized
/// buffers valid for these lengths, with exclusive writable access to out.
/// The USB flag comes only from the serial dispatcher.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atelier_run(
    op: *const u8,
    op_len: usize,
    text: *const u8,
    len: usize,
    usb: bool,
    out: *mut u8,
    cap: usize,
) -> usize {
    if op.is_null()
        || text.is_null()
        || out.is_null()
        || op_len > 8
        || len > 2048
        || !(cap == 384 || (usb && cap == 4096))
    {
        return 0;
    }
    // No borrowed request or reply data escapes this call.
    let slot = &raw mut STATE;
    let Some(state) = (unsafe { &mut *slot }).as_mut() else {
        return 0;
    };
    unsafe {
        state.run(
            slice::from_raw_parts(op, op_len),
            slice::from_raw_parts(text, len),
            usb,
            slice::from_raw_parts_mut(out, cap),
            &mut Device,
        )
    }
}
