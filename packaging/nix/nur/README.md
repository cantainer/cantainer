# Cantainer for the Nix User Repository

[Cantainer](https://cantainer.github.io/cantainer/) runs each program with only the files, network
and programs it declares. This repository is its package in
[NUR](https://github.com/nix-community/NUR), `nur.repos.cantainer.cantainer`: `cant`, `canx`, their
completions and man pages, for Linux (x86_64, arm64) and Macs with Apple silicon.

With [NUR set up](https://github.com/nix-community/NUR#installation):

```sh
nix-shell -p nur.repos.cantainer.cantainer --run 'cant check'
```

or on NixOS:

```nix
environment.systemPackages = [ pkgs.nur.repos.cantainer.cantainer ];
```

It's compiled on your machine, from the source in Cantainer's GitHub release. The hash in
`pkgs/cantainer/release.json` is the one in that release's signed `SHA256SUMS`. NUR doesn't review
the packages it lists.

Every file here is written by
[`packaging/nix/nur.sh`](https://github.com/cantainer/cantainer/blob/main/packaging/nix/nur.sh) in
[cantainer/cantainer](https://github.com/cantainer/cantainer). Please send problems and changes
[there](https://github.com/cantainer/cantainer/issues).

The files here are under the MIT license; Cantainer itself is MIT or Apache-2.0.
