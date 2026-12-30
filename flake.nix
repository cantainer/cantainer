# Cantainer from source with Nix (design/NIX.md): `nix run github:cantainer/cantainer -- check`.
{
  description = "Runs each program with only the files, network and programs it declares";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forAllSystems =
        f:
        lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ] (system: f nixpkgs.legacyPackages.${system});

      cantainer =
        pkgs:
        pkgs.callPackage ./packaging/nix/package.nix {
          # The workspace's version, which dev/release.sh sets.
          version = (lib.importTOML ./Cargo.toml).workspace.package.version;
          # Only what the build and the unit tests read, so other changes don't rebuild it.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./crates
              ./README.md
              ./CHANGELOG.md
              ./SECURITY.md
              ./LICENSE-MIT
              ./LICENSE-APACHE
              ./dist/cant-seccomp.json
              ./packaging/apparmor/cant
              ./design/research/Can-Hub-MCP-Backlog-150.json
            ];
          };
          # Every crate is from crates.io, checked against Cargo.lock's own checksums.
          cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
        };
    in
    {
      packages = forAllSystems (pkgs: {
        cantainer = cantainer pkgs;
        default = cantainer pkgs;
      });

      overlays.default = final: _prev: { cantainer = cantainer final; };

      apps = forAllSystems (
        pkgs:
        let
          app = name: {
            type = "app";
            program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.cantainer}/bin/${name}";
            meta.description = "The ${name} command";
          };
        in
        rec {
          cant = app "cant";
          canx = app "canx";
          default = cant;
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) cantainer;
        in
        {
          inherit cantainer;
        }
        # Virtual machines, which need KVM: GitHub's arm64 runners don't offer it.
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          nixos = pkgs.callPackage ./packaging/nix/nixos-test.nix { inherit cantainer; };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
