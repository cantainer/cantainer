# Cantainer built from source (design/NIX.md), for `callPackage`. The crates come as `cargoDeps` (the
# flake, from the checkout's Cargo.lock) or in the source as `cargoVendorDir` (NUR, from a release's
# own tarball: packaging/nix/nur.sh copies this file there).
# Installs what packaging/obs/cantainer.spec installs, except the AppArmor profile, which is for
# /usr/bin/cant.
{
  lib,
  stdenv,
  buildPackages,
  rustPlatform,
  installShellFiles,
  gitMinimal,
  src,
  version,
  cargoDeps ? null,
  cargoVendorDir ? null,
}:

let
  # Completions and man pages come from the built `cant` itself.
  canRun = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
in
rustPlatform.buildRustPackage {
  pname = "cantainer";
  inherit
    src
    version
    cargoDeps
    cargoVendorDir
    ;

  cargoBuildFlags = [
    "--package=cantainer"
    "--bin=cant"
  ];

  nativeBuildInputs = [ installShellFiles ];

  # On Linux Nix always builds in /build; on macOS in a directory with a new name each time, which
  # would make every build differ (rebuild.sh). Its name is in panic messages, and in the linker's
  # debug entries: those are stripped later anyway, but the program's LC_UUID is a hash over them.
  preBuild = lib.optionalString stdenv.hostPlatform.isDarwin ''
    export RUSTFLAGS="--remap-path-prefix=$NIX_BUILD_TOP=/build -Clink-arg=-Wl,-S ''${RUSTFLAGS-}"
  '';

  # The unit tests, as in the OBS packages: the sandbox tests need a kernel that enforces, not a
  # build sandbox, and run in CI.
  cargoTestFlags = [
    "--workspace"
    "--lib"
    "--bins"
    "--no-fail-fast"
  ];
  # Nix builds inside a macOS sandbox, always. macOS allows no second one, so these can't run
  # there; macos.yml runs them.
  checkFlags = lib.optionals stdenv.hostPlatform.isDarwin (
    map (test: "--skip=${test}") [
      # These need a process that isn't sandboxed yet.
      "darwin::imp::tests::an_allow_list_without_its_proxy_never_runs"
      "darwin::imp::tests::the_macos_version_is_read_and_supported"
      "darwin::sys::tests::a_compile_error_is_libsandboxs_message"
      "darwin::sys::tests::a_profile_compiles_to_bytecode_without_being_applied"
      "darwin::sys::tests::a_profile_that_does_not_compile_is_refused_with_libsandboxs_message"
      "darwin::sys::tests::empty_or_oversized_bytecode_is_refused_before_libsandbox"
      "darwin::sys::tests::lints_profiles_compile"
      "darwin::sys::tests::the_test_process_is_not_sandboxed"
      # These run /bin/ps, which is setuid: the build sandbox doesn't start such programs.
      "session::tests::a_supervisor_is_alive_while_its_start_time_matches"
      "session::tests::running_sessions_and_states_refuse_what_they_must"
    ]
  );
  nativeCheckInputs = [ gitMinimal ];
  # The proxy's tests listen on 127.0.0.1 (macOS's build sandbox refuses that by default).
  __darwinAllowLocalNetworking = true;

  postInstall = ''
    ln -s cant $out/bin/canx
    install -Dm644 -t $out/share/cantainer dist/cant-seccomp.json
    install -Dm644 -t $out/share/doc/cantainer README.md CHANGELOG.md SECURITY.md
    install -Dm644 -t $out/share/licenses/cantainer LICENSE-MIT LICENSE-APACHE
  ''
  + lib.optionalString canRun ''
    mkdir man
    $out/bin/cant man man
    installManPage man/*.1
    for c in cant canx; do
      installShellCompletion --cmd $c \
        --bash <($out/bin/cant completions bash --command $c) \
        --zsh <($out/bin/cant completions zsh --command $c) \
        --fish <($out/bin/cant completions fish --command $c)
    done
  '';

  doInstallCheck = canRun;
  installCheckPhase = ''
    runHook preInstallCheck
    for c in cant canx; do
      [ "$($out/bin/$c --version)" = "$c ${version}" ]
      for f in bash-completion/completions/$c.bash zsh/site-functions/_$c \
        fish/vendor_completions.d/$c.fish man/man1/$c.1.gz; do
        [ -s $out/share/$f ] || { echo "missing or empty: $f"; exit 1; }
      done
    done
    runHook postInstallCheck
  '';

  meta = {
    description = "Runs each program with only the files, network and programs it declares";
    homepage = "https://cantainer.github.io/cantainer/";
    changelog = "https://github.com/cantainer/cantainer/blob/v${version}/CHANGELOG.md";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "cant";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "aarch64-darwin"
    ];
  };
}
