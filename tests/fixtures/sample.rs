#![allow(dead_code)]

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
    label: [u8; 16],
}

static mut GLOBAL_POINT: Point = Point {
    x: 10,
    y: 20,
    label: *b"ida-mcp global!!",
};

static GLOBAL_COUNT: i32 = 42;

#[no_mangle]
pub extern "C" fn idamcp_add(a: i32, b: i32) -> i32 {
    a + b
}

#[no_mangle]
pub extern "C" fn idamcp_fib(n: u32) -> u32 {
    if n < 2 {
        n
    } else {
        idamcp_fib(n - 1) + idamcp_fib(n - 2)
    }
}

#[no_mangle]
pub extern "C" fn idamcp_hello() -> *const u8 {
    b"hello from ida-mcp\0".as_ptr()
}

fn main() {
    let _ = idamcp_add(1, 2);
    unsafe {
        let _ = GLOBAL_POINT.x + GLOBAL_COUNT;
    }
}
