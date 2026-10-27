{
  lib,
  config,
  ...
}:

let
  inherit (builtins)
    storeDir
    ;

  inherit (lib)
    attrValues
    escapeRegex
    fakeHash
    head
    match
    mkOption
    mkPackageOption
    toJSON
    types
    unsafeDiscardOutputDependency
    ;

  autopen = config.tests.autopen.package;

  inherit (config.tests.autopen) signingKey;

  remoteKeyTest = autopen.remoteKeyTest.override {
    inherit signingKey;
    socketPath = "/run/autopen/socket";
  };

  inherit (remoteKeyTest)
    remoteSigningKey
    test
    ;

  testDrvPath = unsafeDiscardOutputDependency test.drvPath;

  # We need the build dependency closure of the test derivation to be
  # present in the test node’s Nix store so we can try to build it, but
  # if we included `test.drvPath` in `virtualisation.additionalPaths`,
  # it would try to build all the derivations on the host first to
  # include their outputs, likely failing (as we can’t expect to build
  # derivations requiring access to the autopen socket on the host).
  #
  # `unsafeDiscardOutputDependency` is meant to fix this, but is broken
  # with `exportReferencesGraph`; see
  # <https://github.com/NixOS/nix/issues/7330>. Instead, we do a
  # horrific hack: get a derivation that depends on the right things to
  # list the entire visible contents of the store within its sandbox,
  # in stubbed‐out `nix-store --dump-db` format. Then we can register
  # the paths and go about our business as usual.
  #
  # (This only works when sharing the host’s Nix store via 9P, so that
  # the files themselves are already present in `/nix/store` but just
  # not registered in the database; actually copying paths would be
  # slower and more annoying, though it is possible.)
  testBuildClosureInfo =
    config.node.pkgs.runCommand "autopen-test-build-closure-info"
      {
        inherit testDrvPath fakeHash;
        strictDeps = true;
        __structuredAttrs = true;
      }
      ''
        mkdir -- "$out"
        printf "%s\n$fakeHash\n0\n\n0\n" "$NIX_STORE/"* > "$out/registration"
      '';

  testSignatureDrvHashes =
    let
      drvHash = drv: head (match "${escapeRegex storeDir}/([^-]+)-.*" drv.drvPath);
    in
    map drvHash (
      [
        test.entries.signature
        test.entries.uefiCertificate.signature
        test.entries.fwupd-efi-signed.signedPe.signature
        test.entries.systemd-boot-signed.signedPe.signature
      ]
      ++ map (signedPe: signedPe.signature) (attrValues test.entries.shim-signed.signedPes)
    );
in

{
  options = {
    tests.autopen = {
      name = mkOption {
        type = types.str;
        default = "software-key";
      };

      package = mkPackageOption config.node.pkgs "autopen" {
        pkgsText = "config.node.pkgs";
      };

      signingKey = mkPackageOption autopen "signing key" {
        pkgsText = "config.tests.autopen.package";
        default = "testSigningKey";
      };
    };
  };

  config = {
    name = "autopen-${config.tests.autopen.name}";

    # TODO: This should be able to work with containers if they could use
    # writable stores.
    nodes = {
      machine =
        { pkgs, ... }:
        {
          nix = {
            # TODO: Ask Nix upstream about cgroup attestation patch.
            package = pkgs.lixPackageSets.latest.lix;

            settings = {
              substitute = false;
              extra-sandbox-paths = [ "/run/autopen" ];
              extra-experimental-features = [ "cgroups" ];
              use-cgroups = true;
            };
          };

          systemd.sockets.autopen = {
            wantedBy = [ "multi-user.target" ];
            socketConfig = {
              ListenStream = "/run/autopen/socket";
              SocketGroup = "nixbld";
              SocketMode = "0660";
            };
          };

          systemd.services.autopen = {
            serviceConfig = {
              Type = "exec";
              ExecStart = lib.concatStringsSep " " [
                (lib.getExe autopen)
                "serve"
                "--log"
                "debug"
                "--signing-key-ref"
                remoteSigningKey.fileRefPath
                "\${CREDENTIALS_DIRECTORY}/signing-key"
              ];

              LoadCredential = "signing-key:${signingKey}";

              ProcSubset = "pid";
              DynamicUser = true;
              CapabilityBoundingSet = [ "" ];
              UMask = "0077";
              ProtectHome = true;
              PrivateDevices = true;
              PrivateNetwork = true;
              PrivateIPC = true;
              PrivateUsers = "self";
              ProtectHostname = true;
              # `ProtectClock` is redundant to `PrivateDevices`.
              ProtectKernelTunables = true;
              ProtectKernelModules = true;
              ProtectKernelLogs = true;
              # autopen needs to read cgroups for peer attestation, so
              # this can’t be `private` or `strict`.
              ProtectControlGroups = true;
              RestrictAddressFamilies = "none";
              RestrictNamespaces = true;
              LockPersonality = true;
              MemoryDenyWriteExecute = true;
              RestrictRealtime = true;
              SystemCallFilter = [
                "@system-service"
                "~@privileged"
                "~@resources"
              ];
              SystemCallArchitectures = "native";
              IPAddressDeny = "any";
            };
          };

          virtualisation.additionalPaths = [
            autopen.tests.softwareKey.drvPath
          ];
        };
    };

    testScript = ''
      machine.succeed("nix-store --store local --load-db < ${testBuildClosureInfo}/registration")
      machine.wait_for_unit("autopen.socket")
      machine.succeed("nix-build --store daemon --verbose ${testDrvPath}")

      # Check that the server attested the derivation hash of the builds.
      for hash in ${toJSON testSignatureDrvHashes}:
          machine.succeed(f"journalctl --unit=autopen.service --grep={hash}")

      machine.succeed("cp -R --dereference result out")
      machine.copy_from_machine("out", "")
    '';
  };
}
