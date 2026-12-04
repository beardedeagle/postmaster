//! Thin binary entry point.
//!
//! The library crate owns CLI dispatch and secret handling so tests can call
//! those paths directly. See `lib.rs` and the submodule contracts.

fn main() -> std::process::ExitCode {
    postmaster::main()
}
