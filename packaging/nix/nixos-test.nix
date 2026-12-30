# Cantainer on NixOS, in virtual machines: nixos-checks.sh, run by an ordinary user on a plain
# NixOS and on one with AppArmor and without the stub loader. Two web servers stand in for the
# internet, which Nix's build sandbox doesn't have. Needs KVM.
{
  testers,
  runCommand,
  openssl,
  cantainer,
}:
let
  servers = [
    "allowed.test"
    "other.test"
  ];
  # A certificate authority made for this test, and one certificate for both servers.
  tls = runCommand "nixos-test-tls" { nativeBuildInputs = [ openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=Cantainer test CA" \
      -keyout ca.key -out ca.crt
    openssl req -newkey rsa:2048 -nodes -subj "/CN=allowed.test" -keyout server.key -out server.csr
    printf 'subjectAltName=DNS:allowed.test,DNS:other.test\n' > ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 36500 \
      -extfile ext -out server.crt
  '';
  desktop =
    { nodes, pkgs, ... }:
    {
      environment.systemPackages = [
        cantainer
        pkgs.curl
        pkgs.git
        pkgs.jq
        pkgs.tree
        pkgs.vim
      ];
      users.users.alice = {
        isNormalUser = true;
        packages = [ pkgs.hello ];
      };
      security.pki.certificateFiles = [ "${tls}/ca.crt" ];
      networking.hosts.${nodes.server.networking.primaryIPAddress} = servers;
    };
in
testers.runNixOSTest {
  name = "cantainer";

  nodes = {
    plain = desktop;
    hardened = {
      imports = [ desktop ];
      security.apparmor.enable = true;
      environment.stub-ld.enable = false;
    };
    server = {
      networking.firewall.allowedTCPPorts = [ 443 ];
      services.nginx = {
        enable = true;
        virtualHosts.${builtins.head servers} = {
          default = true;
          onlySSL = true;
          serverAliases = builtins.tail servers;
          sslCertificate = "${tls}/server.crt";
          sslCertificateKey = "${tls}/server.key";
          locations."/".return = "200 hello";
        };
      };
    };
  };

  testScript = ''
    start_all()
    server.wait_for_unit("nginx.service")
    server.wait_for_open_port(443)
    for machine in [plain, hardened]:
        machine.wait_for_unit("multi-user.target")
        machine.wait_until_succeeds("curl -sSf https://allowed.test", timeout=60)
        print(machine.succeed("uname -r; cat /sys/kernel/security/lsm; ls -l /lib64 || true"))
        print(
            machine.succeed(
                "su - alice -c 'bash ${./nixos-checks.sh} https://allowed.test https://other.test' 2>&1"
            )
        )
  '';
}
