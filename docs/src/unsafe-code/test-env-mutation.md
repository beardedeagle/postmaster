# Environment isolation in tests

Tests for environment key loading, credential source selection, and setup
start an instance of the test binary with `Command::env_clear` and
`Command::env`. The subprocess runs one case with explicit keys and source
settings. It inherits `TMPDIR` when set so temporary files use the test runner's
scratch space.

The test process's own environment stays intact while tests run in parallel.
The subprocess helper in `src/test_util.rs` stops a timed-out child and bounds
the wait for it to exit.
