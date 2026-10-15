{
  lib,
  callPackage,
  rustPlatform,
  capnproto,
  pkg-config,
  pcsclite,
  autopen,
  testers,
  pkgsLinux,

  src,
  cargoLock,
}:

rustPlatform.buildRustPackage {
  pname = "autopen";
  version = "0.2.0";

  inherit src cargoLock;

  buildAndTestSubdir = "autopen";

  nativeBuildInputs = [
    capnproto
    pkg-config
  ];

  buildInputs = [
    pcsclite
  ];

  useNextest = true;

  cargoTestFlags = [ "--max-fail=all" ];

  strictDeps = true;

  __structuredAttrs = true;

  passthru = {
    internal = callPackage ./internal.nix { };

    signingKey = callPackage ./signing-key.nix { };

    sign = callPackage ./sign.nix { };

    x509 = callPackage ./x509.nix { };

    authenticode = callPackage ./authenticode.nix { };

    mkTest = callPackage ./tests { };

    testSigningKey = autopen.signingKey.import {
      name = "autopen-test-rsa3072-pkcs1-sha256";
      path = ./tests/test-rsa3072-pkcs1-sha256-signing-key.bin;
    };

    remoteKeyTest = callPackage ./tests/remote.nix { };

    tests = {
      softwareKey = autopen.mkTest {
        signingKey = autopen.testSigningKey;
      };

      nixosSoftwareKey = testers.runNixOSTest {
        imports = [ ./tests/nixos.nix ];
        tests.autopen.package = pkgsLinux.autopen;
      };

      nixosCanokey = autopen.tests.nixosSoftwareKey.extend {
        modules = [ ./tests/nixos-canokey.nix ];
      };

      nixosTlog = autopen.tests.nixosSoftwareKey.extend {
        modules = [
          ./tests/nixos-tlog.nix
          {
            tests.autopen.logSource = autopen.tests.nixosSoftwareKey.extend {
              modules = [ ./tests/nixos-tlog.nix ];
            };
          }
        ];
      };
    };
  };

  meta = {
    description = "Cryptographic signing tool with an object‐capability interface";
    homepage = "https://github.com/emilazy/boot-security-tools/tree/autopen";
    license = lib.licenses.blueOak100;
    sourceProvenance = [ lib.sourceTypes.fromSource ];
    teams = [ lib.teams.boot-security ];
    mainProgram = "autopen";
    platforms = lib.platforms.unix;
  };
}
