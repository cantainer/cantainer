{ lib, pkgs, ... }:
{
  name = "cantainer";
  meta.maintainers = with lib.maintainers; [ arieradle ];

  nodes.machine = {
    imports = [ ./common/user-account.nix ];
    environment.systemPackages = [
      pkgs.cantainer
      pkgs.curl
    ];
    services.nginx = {
      enable = true;
      virtualHosts.localhost.locations."/".return = "200 hello";
    };
  };

  testScript = ''
    def alice(command):
        return f"su - alice -c '{command}' 2>&1"

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_open_port(80)
    machine.succeed(alice("cant check"))

    with subtest("a file named on the command line is readable"):
        machine.succeed(alice("echo granted > notes.txt"))
        assert machine.succeed(alice("cant run cat notes.txt")) == "granted\n"

    with subtest("a file in ~/.ssh isn't"):
        machine.succeed(alice("mkdir .ssh && echo secret > .ssh/id_test"))
        machine.succeed(alice("cat .ssh/id_test"))
        out = machine.fail(alice("cant run cat .ssh/id_test"))
        assert "is protected" in out and "secret" not in out, out

    with subtest("a program that declares no network has none"):
        machine.succeed(alice("curl -sSf http://127.0.0.1/"))
        machine.succeed(alice("cant run curl-net -sSf http://127.0.0.1/"))
        out = machine.fail(alice("cant run curl -sSf http://127.0.0.1/"))
        assert "hello" not in out, out
  '';
}
