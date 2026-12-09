# This is a candidate expression for submission to nixpkgs under
# pkgs/by-name/po/postmaster/package.nix
#
# Usage for testing locally (inside a nixpkgs checkout):
#   nix-build -E 'with import ./. {}; callPackage ./path/to/this.nix {}'
#
# Steps before real submission:
#   1. Tag a release in this repo (e.g. v0.1.0) that matches Cargo.toml version.
#   2. Replace the placeholder hash with the real one:
#        nix-prefetch-url --unpack https://github.com/beardedeagle/postmaster/archive/refs/tags/v0.1.0.tar.gz
#        (or use nix-update / pkgs/by-name update machinery later)
#   3. Add yourself to maintainers/maintainer-list.nix if not present.
#   4. Set meta.maintainers appropriately.
#   5. Run nixpkgs-review and ensure ofborg builds on linux + darwin.
#
# Notes:
# - The Rust crate lives at the repository root.
# - Use a rustPlatform with Rust 1.100.1 or newer.
# - cargoLock vendors the crates.io dependencies and the pinned ecies Git source.

{ lib
, rustPlatform
, fetchFromGitHub
}:

rustPlatform.buildRustPackage rec {
  pname = "postmaster";
  version = "0.1.0";

  src = fetchFromGitHub {
    owner = "beardedeagle";
    repo = "postmaster";
    rev = "v${version}";
    hash = "sha256-PLACEHOLDER"; # update after tagging
  };

  cargoLock = {
    lockFile = src + "/Cargo.lock";
    outputHashes."ecies-0.3.0" = "sha256-Fk6O0qfXNLoYOnGm4mjS/tsGJDH34c33YoYaPbkkJ4Q=";
  };

  meta = {
    description = "postmaster credential bridge: serves decrypted secret values as systemd LoadCredential AF_UNIX sources";
    homepage = "https://github.com/beardedeagle/postmaster";
    license = lib.licenses.mit;
    maintainers = with lib.maintainers; [ ]; # replace when you have an entry
    mainProgram = "postmaster";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
