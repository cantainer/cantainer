{
  lib,
  stdenv,
  fetchFromGitHub,
  gitMinimal,
  installShellFiles,
  nix-update-script,
  nixosTests,
  rustPlatform,
  versionCheckHook,
}:

rustPlatform.buildRustPackage (finalAttrs: {
  pname = "cantainer";
  version = "0.0.69";

  __structuredAttrs = true;

  src = fetchFromGitHub {
    owner = "cantainer";
    repo = "cantainer";
    tag = "v${finalAttrs.version}";
    hash = "sha256-yN8pzG7BcKsNDJP56yDE0wExB0cSPDNYy0lXAy5rGKA=";
  };

  cargoHash = "sha256-qx2MT3NNbETqK4OlJPdgV4NRkD5IwTZfHsRYDq1HjWw=";

  cargoBuildFlags = [
    "--package=cantainer"
    "--bin=cant"
  ];

  nativeBuildInputs = [ installShellFiles ];

  # The build directory has a new name each time on Darwin. It ends up in panic messages, and in
  # the linker's debug entries, which LC_UUID is a hash of.
  preBuild = lib.optionalString stdenv.hostPlatform.isDarwin ''
    export RUSTFLAGS="--remap-path-prefix=$NIX_BUILD_TOP=/build -Clink-arg=-Wl,-S ''${RUSTFLAGS-}"
  '';

  # The other tests start sandboxes of their own, which the build sandbox doesn't allow.
  cargoTestFlags = [
    "--workspace"
    "--lib"
    "--bins"
    "--no-fail-fast"
  ];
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
      # These run /bin/ps, which is setuid.
      "session::tests::a_supervisor_is_alive_while_its_start_time_matches"
      "session::tests::running_sessions_and_states_refuse_what_they_must"
    ]
  );
  nativeCheckInputs = [ gitMinimal ];
  # The tests listen on 127.0.0.1.
  __darwinAllowLocalNetworking = true;

  postInstall = ''
    ln -s cant $out/bin/canx
    install -Dm644 -t $out/share/cantainer dist/cant-seccomp.json
    install -Dm644 -t $out/share/doc/cantainer README.md CHANGELOG.md SECURITY.md
    install -Dm644 -t $out/share/licenses/cantainer LICENSE-MIT LICENSE-APACHE
  ''
  + lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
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

  doInstallCheck = true;
  nativeInstallCheckInputs = [ versionCheckHook ];

  passthru = {
    tests = {
      inherit (nixosTests) cantainer;
    };
    updateScript = nix-update-script { };
  };

  meta = {
    description = "Runs each program with only the files, network and programs it declares";
    homepage = "https://cantainer.github.io/cantainer/";
    changelog = "https://github.com/cantainer/cantainer/blob/v${finalAttrs.version}/CHANGELOG.md";
    license = with lib.licenses; [
      mit
      asl20
    ];
    maintainers = with lib.maintainers; [ arieradle ];
    mainProgram = "cant";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "aarch64-darwin"
    ];
  };
})
