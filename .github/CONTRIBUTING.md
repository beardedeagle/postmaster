# Contributing to postmaster

Postmaster decrypts local secret inputs, projects values into the application,
and replaces the launcher with the target binary through `execvp`.

External contributions are welcome.

By submitting a contribution you agree that it is licensed under the
project's [MIT license](../LICENSE) (inbound = outbound).

## Ground rules

- **Keep checks in the Justfile.** Git hooks and workflow definitions call
  the same recipes. Runner setup still needs separate verification, and a
  local pass doesn't establish that hosted CI ran. Don't add a CI check
  without a matching recipe.
- **Treat warnings as failures.** Clippy runs with `-D warnings`.
  Formatting and dependency license, source, and advisory checks must pass.
- **Test the behavior.** Add a regression that fails without the change.
  Match the crate's existing unit and integration tests.
- **This is a security tool.** Secret material, private keys, and
  decrypted values are core to its purpose. Changes to the decrypt path,
  key handling, or injection modes get extra scrutiny.

## Getting set up

You need Rust 1.100.1 or newer, [`just`](https://just.systems), and
[`lefthook`](https://lefthook.dev) for the git hooks.
`rust-toolchain.toml` selects the toolchain and required components through
`rustup`.

```sh
git clone git@github.com:beardedeagle/postmaster.git
cd postmaster
lefthook install     # wire up the pre-commit / pre-push hooks
just --list          # see every available recipe
```

## The development loop

Run the Rust gate before pushing. It includes native and release checks,
Linux-target Clippy, a locked build, and tests.

The `Quality (ubuntu-latest)` and `Quality (macos-latest)` checks are required
on `main`.

The Ubuntu check runs the native Rust suite and the sandboxed Nix package
check. Tests named `native_key_files` exercise filesystem custody and Linux
ACLs in the native Rust suite. The Nix sandbox runs the ACL permission tests
against serialized fixtures. The Ubuntu check then runs `just test-nix-systemd`
against the Nix-built binary to exercise kernel ACLs, real credential
projection, and inherited socket activation. It runs
`just test-nix-systemd-watchdog` to exercise recovery under systemd. Both
recipes require Linux with systemd and non-interactive `sudo`.
The macOS check builds the socket custody test as the runner and runs that
one test with non-interactive `sudo` through `just test-macos-bind-custody`.
It runs `just test-launchd-watchdog` as a non-root user with a GUI launchd
domain and access to create disposable HFS+ RAM disks.

```sh
just ci-rust     # fmt-check, native/release/Linux clippy, build, test
just ci          # ci-rust + nix flake check
just docs        # mdBook build
```

CI and Nix run the same recipes on pull requests and manual runs.
The Rust gate also exercises the runner setup actions without installing tools.
Report local and hosted results separately in the PR.

The Docs workflow builds pull requests and `main`, then uploads the book as a
Pages artifact. Only pushes and manual runs on `main` publish it through the
`github-pages` environment.

For dependency policy checks:

```sh
just deny        # advisories, bans, licenses, sources
just audit       # advisory database check, warnings fail
```

## Submitting a change

Release tooling has its own focused checks:

```sh
just release-test
just release-build aarch64-apple-darwin # select the native target
```

These require Python 3.11 or newer.
The [release guide](../docs/src/development/releases.md) describes GitHub
attestations, tag/manual publication, and consumer verification.

1. Branch off `main` (`git switch -c fix/short-description`).
2. Make the change and add tests where needed.
3. Run the full `just ci`.
4. Open a PR. Use the PR template.
5. Include verification evidence and unresolved limits. Reviews focus on
   correctness, security, and consistency with the existing code.

## Reporting bugs and requesting features

Use the GitHub issue templates. For security issues, see
[Security policy](SECURITY.md) and report privately through advisories or the
contact in that file.
