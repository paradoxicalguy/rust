//@ needs-target-std
// An imported format string must retain its spans when its original file is gone.
// Also exercise a diagnostic pointing into the dependency after removal.
use run_make_support::{rfs, rustc};

fn compile() -> Vec<u8> {
    rustc()
        .edition("2021")
        .input("consumer.rs")
        .crate_type("lib")
        .extern_("dep", "libdep.rmeta")
        .emit("metadata")
        .output("libconsumer.rmeta")
        .run();
    rfs::read("libconsumer.rmeta")
}

fn main() {
    rustc()
        .edition("2021")
        .input("dep.rs")
        .crate_type("lib")
        .arg("-Zembed-source-in-metadata")
        .emit("metadata")
        .output("libdep.rmeta")
        .run();
    let before = compile();
    rfs::remove_file("dep.rs");
    assert!(before == compile());
    rustc()
        .edition("2021")
        .input("bad.rs")
        .crate_type("lib")
        .extern_("dep", "libdep.rmeta")
        .emit("metadata")
        .run_fail()
        .assert_stderr_contains("pub fn take(value: u32)");
}
