{
  lib,
  callPackage,
  rustPlatform,
  capnproto,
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
  ];

  useNextest = true;

  cargoTestFlags = [ "--max-fail=all" ];

  strictDeps = true;

  __structuredAttrs = true;

  passthru = {
    lib = callPackage ./lib { };

    mkTest = callPackage ./tests { };

    testSigningKey = autopen.lib.signingKey.import {
      name = "autopen-test-rsa3072-pkcs1-sha256";
      path = ./tests/test-rsa3072-pkcs1-sha256-signing-key.bin;
    };

    remoteKeyTest = callPackage ./tests/remote.nix { };

    tests = {
      softwareKey = autopen.mkTest {
        signingKey = autopen.testSigningKey;
      };

      nixos = testers.runNixOSTest {
        imports = [ ./tests/nixos.nix ];
        _module.args = {
          inherit (pkgsLinux) autopen;
        };
      };
    };
  };

  meta = {
    description = "Cryptographic signing tool with an object‐capability interface";
    homepage = "https://github.com/emilazy/boot-security-tools/tree/autopen";
    license = lib.licenses.blueOak100;
    sourceProvenance = [ lib.sourceTypes.fromSource ];
    maintainers = [ lib.maintainers.emily ];
    mainProgram = "autopen";
    platforms = lib.platforms.unix;
  };
}
