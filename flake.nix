{
  description = ''
    Postmaster decrypts local secret inputs and delivers values through
    environment variables, files, or credentials before execvp replaces the
    launcher with the application. Deployment tools generate exec.json and
    provide local keys, storage, permissions, and service-manager policy.
  '';

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  # Nixpkgs 26.05 is the last stable series supporting Intel macOS.
  inputs.nixpkgs-intel-darwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
  inputs.rust-overlay.url = "github:oxalica/rust-overlay";
  inputs.rust-overlay.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { self, nixpkgs, nixpkgs-intel-darwin, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems
        (system:
          let
            source = if system == "x86_64-darwin" then nixpkgs-intel-darwin else nixpkgs;
            pkgs = import source {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            };
          in f pkgs);
    in
    {
      packages = forAll (pkgs: rec {
        postmaster = pkgs.callPackage ./package.nix { };
        default = postmaster;
      });

      overlays.default = final: _prev: {
        postmaster = final.callPackage ./package.nix { };
      };

      checks = forAll (pkgs:
        {
          postmaster = self.packages.${pkgs.stdenv.hostPlatform.system}.postmaster;
        });
    };
}
