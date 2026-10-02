# SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
#
# SPDX-License-Identifier: BlueOak-1.0.0

{
  lib,
  stdenv,
  buildPackages,
  cargo,
  clippy,
  cargo-audit,
  rustsec-advisory-db,
  cargo-deny,

  src,
  cargoLock,
}:

packages:

let
  mkCargoCheck = lib.extendMkDerivation {
    constructDrv = stdenv.mkDerivation;

    extendDrvArgs =
      finalAttrs:
      {
        nativeBuildInputs ? [ ],
        cargoCheckFlags ? [ ],
        ...
      }:
      {
        name = "cargo-${finalAttrs.cargoCheckCommand}";

        nativeBuildInputs = [
          cargo
        ]
        ++ nativeBuildInputs;

        inherit cargoCheckFlags;

        dontConfigure = true;

        buildPhase = ''
          runHook preBuild

          echoCmd "cargo $cargoCheckCommand flags" "''${cargoCheckFlags[@]}"
          ${buildPackages.rust.envVars.setEnv} \
            cargo "$cargoCheckCommand" "''${cargoCheckFlags[@]}"

          runHook postBuild
        '';

        installPhase = ''
          runHook preInstall

          mkdir -- "$out"

          runHook postInstall
        '';

        __structuredAttrs = true;

        strictDeps = true;

        # TODO meta
      };
  };

  mkCargoBuildCheck =
    package: cargoCheckCommand: f:
    package.overrideAttrs (
      prevAttrs:
      {
        name = "${prevAttrs.pname}-cargo-${cargoCheckCommand}";

        inherit cargoCheckCommand;
        cargoCheckFlags = [ ];

        doCheck = false;
        dontCargoInstall = true;

        cargoBuildType = "debug";
        cargoCheckType = "debug";

        buildPhase = ''
          runHook preBuild

          cargoCheckFlags=(
            -j "$NIX_BUILD_CORES"
            --target "$rustHostPlatformSpec"
            --frozen
            "''${cargoCheckFlags[@]}"
          )
          pushd -- "$buildAndTestSubdir"
          echoCmd "cargo $cargoCheckCommand flags" "''${cargoCheckFlags[@]}"
          ${buildPackages.rust.envVars.setEnv} \
            cargo "$cargoCheckCommand" "''${cargoCheckFlags[@]}"
          popd

          runHook postBuild
        '';

        installPhase = ''
          runHook preInstall

          mkdir -- "$out"

          runHook postInstall
        '';

        inherit (buildPackages.rust.envVars)
          rustHostPlatform
          rustHostPlatformSpec
          ;
      }
      // f prevAttrs
    );
in

{
  cargo-audit = mkCargoCheck {
    inherit src;

    nativeBuildInputs = [ cargo-audit ];

    cargoCheckCommand = "audit";

    cargoCheckFlags = [
      "--db"
      "${rustsec-advisory-db}"
    ];
  };

  cargo-deny = mkCargoCheck {
    inherit src;

    # TODO
    cargoDeps = buildPackages.rustPlatform.importCargoLock cargoLock;

    nativeBuildInputs = [
      buildPackages.rustPlatform.cargoSetupHook
      cargo-deny
    ];

    cargoCheckCommand = "deny";

    cargoCheckFlags = [
      "--offline"
      "check"
      "bans"
      "licenses"
      "sources"
      "--deny"
      "warnings"
    ];
  };
}
// lib.concatMapAttrs (name: package: {
  "${name}-cargo-clippy" = mkCargoBuildCheck package "clippy" (prevAttrs: {
    nativeBuildInputs = prevAttrs.nativeBuildInputs or [ ] ++ [ clippy ];

    cargoCheckFlags = [
      "--all-targets"
      "--no-deps"
      "--"
      "--deny"
      "warnings"
    ];
  });

  "${name}-cargo-doc" = mkCargoBuildCheck package "doc" (prevAttrs: {
    cargoCheckFlags = [
      "--no-deps"
      "--document-private-items"
    ];

    packageName = name;

    dontInstall = false;

    installPhase = ''
      runHook preInstall

      mkdir -p -- "$out/share/doc"
      mv "target/$rustHostPlatform/doc" -- "$out/share/doc/$packageName"

      runHook postInstall
    '';

    env = prevAttrs.env or { } // {
      RUSTDOCFLAGS = "--deny warnings";
    };
  });
}) packages
