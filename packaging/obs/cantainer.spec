#
# spec file for package cantainer, built by the openSUSE Build Service
# (home:arieradle:cantainer) for openSUSE and Fedora. design/OBS.md explains how it gets there.
#
# Built from the release's own source with its vendored crates (vendor/), one tarball attached
# to the GitHub release (packaging/obs/sources.sh) and shared with the Debian packages,
# offline and --frozen to Cargo.lock. dev/release.sh sets Version; OBS counts its rebuilds in
# Release.
#

Name:           cantainer
Version:        0.0.64
Release:        0
Summary:        Run every executable as a least-privilege capsule
License:        MIT OR Apache-2.0
URL:            https://cantainer.github.io/cantainer/
Source0:        https://github.com/cantainer/cantainer/releases/download/v%{version}/cantainer-%{version}.tar.xz
# The architectures cant's sandbox is built and tested for (riscv64 builds upstream, but isn't
# one of this project's OBS targets).
ExclusiveArch:  x86_64 aarch64
BuildRequires:  cargo >= 1.88
BuildRequires:  gcc
BuildRequires:  rust >= 1.88

# Line tables are enough for backtraces, and give both distributions' debuginfo split
# something to keep; the package strips the binary itself.
%global cargo_env export CARGO_HOME="$PWD/.cargo-home" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none
%global test_units --config profile.release.package.cantainer.codegen-units=16 --config profile.release.package.cant-build.codegen-units=16 --config profile.release.package.cant-import.codegen-units=16 --config profile.release.package.cant-launch.codegen-units=16 --config profile.release.package.cant-manifest.codegen-units=16 --config profile.release.package.cant-pack.codegen-units=16 --config profile.release.package.cant-policy.codegen-units=16 --config profile.release.package.cant-proxy.codegen-units=16 --config profile.release.package.cant-registry.codegen-units=16 --config profile.release.package.cant-store.codegen-units=16

%description
Cantainer runs a program as a "cant": it can touch only what its label
declares and the files named on its command line. The Linux kernel enforces
this with Landlock and seccomp, with no daemon and no root. Cans package a
program, its libraries and its label as signed OCI artifacts, so MCP servers,
AI agent tools and other command-line programs run with exactly the files,
network hosts and programs they need. Installs the cant and canx commands.

%prep
%autosetup -p1
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

%build
%{cargo_env}
cargo build --release --offline --frozen -p cantainer --bin cant
mkdir -p generated/completions generated/man
for shell in bash zsh fish; do
  target/release/cant completions "$shell" > "generated/completions/cant.$shell"
  target/release/cant completions "$shell" --command canx > "generated/completions/canx.$shell"
done
target/release/cant man generated/man

%install
install -Dm755 target/release/cant %{buildroot}%{_bindir}/cant
ln -s cant %{buildroot}%{_bindir}/canx
for c in cant canx; do
  install -Dm644 "generated/completions/$c.bash" "%{buildroot}%{_datadir}/bash-completion/completions/$c"
  install -Dm644 "generated/completions/$c.zsh" "%{buildroot}%{_datadir}/zsh/site-functions/_$c"
  install -Dm644 "generated/completions/$c.fish" "%{buildroot}%{_datadir}/fish/vendor_completions.d/$c.fish"
done
install -Dm644 -t %{buildroot}%{_mandir}/man1 generated/man/*.1
install -dm755 %{buildroot}%{_sysconfdir}/cantainer/cants
install -Dm644 packaging/apparmor/cant %{buildroot}%{_datadir}/cantainer/apparmor/cant
install -Dm644 dist/cant-seccomp.json %{buildroot}%{_datadir}/cantainer/cant-seccomp.json

%check
# The same profile as %build, so the dependencies it compiled are reused.
%{cargo_env}
# What needs no kernel isolation: the libraries' and the CLI's unit tests. The sandbox tests
# (Landlock, seccomp, namespaces) run in cantainer's CI, on kernels that have them; a build VM
# isn't the kernel the package runs on. The workspace's own crates (rebuilt for the tests in
# any case) in 16 code generation units: a single one, the release profile's, is for the
# shipped binary's size and speed, and made these test builds the slowest step.
cargo test --release --offline --frozen --workspace --lib --bins %{test_units}
target/release/cant --version | grep -qx "cant %{version}"
# What this build machine's kernel supports, for the log only.
target/release/cant check || :

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md CHANGELOG.md SECURITY.md
%{_bindir}/cant
%{_bindir}/canx
%dir %{_sysconfdir}/cantainer
%dir %{_sysconfdir}/cantainer/cants
%{_datadir}/cantainer
%{_datadir}/bash-completion/completions/cant
%{_datadir}/bash-completion/completions/canx
%if 0%{?suse_version}
# openSUSE: these directories belong to zsh and fish, which needn't be installed.
%dir %{_datadir}/zsh
%dir %{_datadir}/zsh/site-functions
%dir %{_datadir}/fish
%dir %{_datadir}/fish/vendor_completions.d
%endif
%{_datadir}/zsh/site-functions/_cant
%{_datadir}/zsh/site-functions/_canx
%{_datadir}/fish/vendor_completions.d/cant.fish
%{_datadir}/fish/vendor_completions.d/canx.fish
%{_mandir}/man1/cant*.1*
%{_mandir}/man1/canx.1*

%changelog
* Wed Dec 23 2026 Arie Radle <arie.radle@gmail.com>
- Built from the upstream release by the openSUSE Build Service; the changes
  are in the package's CHANGELOG.md.
