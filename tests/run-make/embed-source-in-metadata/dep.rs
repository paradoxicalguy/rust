#[macro_export]
macro_rules! report {
    ($x:expr) => { panic!("x = {}", $x) };
}

pub fn take(value: u32) {
    let _ = value;
}
