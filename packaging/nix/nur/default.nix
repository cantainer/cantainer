# Cantainer for the Nix User Repository: `nur.repos.cantainer.cantainer`.
{
  pkgs ? import <nixpkgs> { },
}:

let
  release = pkgs.lib.importJSON ./pkgs/cantainer/release.json;
in
{
  cantainer = pkgs.callPackage ./pkgs/cantainer/package.nix {
    inherit (release) version;
    # The release's own source with every crate its Cargo.lock pins, so this is the only download.
    # The hash is the one in the release's signed SHA256SUMS.
    src = pkgs.fetchurl { inherit (release) url sha256; };
    cargoVendorDir = "vendor";
  };
}
