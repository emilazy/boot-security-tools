# SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
#
# SPDX-License-Identifier: BlueOak-1.0.0

{
  inputs = {
    nixpkgs = {
      url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    };

    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    rustsec-advisory-db = {
      url = "github:RustSec/advisory-db";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      treefmt-nix,
      rustsec-advisory-db,
    }:
    let
      inherit (nixpkgs.lib)
        attrValues
        concatMapAttrs
        extends
        fileset
        genAttrs
        importTOML
        makeScope
        mapAttrs'
        mapCartesianProduct
        recurseIntoAttrs
        ;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      eachSystem = f: genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      treefmtEval = eachSystem (_system: pkgs: treefmt-nix.lib.evalModule pkgs ./nix/treefmt.nix);

      devChecks = eachSystem (
        system: pkgs:
        {
          reuse = pkgs.runCommand "reuse-check" { nativeBuildInputs = [ pkgs.reuse ]; } ''
            cd ${self}
            reuse lint
            touch $out
          '';

          treefmt = treefmtEval.${system}.config.build.check self;
        }
        // pkgs.callPackage ./nix/cargo-checks.nix {
          inherit
            rustsec-advisory-db
            src
            cargoLock
            ;
        } self.packages.${system}
      );

      workspaceCargoToml = importTOML ./Cargo.toml;

      src = fileset.toSource {
        root = ./.;
        fileset = fileset.unions (
          [
            ./.cargo
            ./LICENSES/BlueOak-1.0.0.txt
            ./Cargo.toml
            ./Cargo.lock
            ./Cargo.lock.license
            ./clippy.toml
          ]
          ++
            mapCartesianProduct ({ members, include }: fileset.maybeMissing (./. + "/${members}/${include}"))
              {
                inherit (workspaceCargoToml.workspace) members;
                inherit (workspaceCargoToml.workspace.package) include;
              }
        );
      };

      cargoLock = {
        lockFile = ./Cargo.lock;
        outputHashes = {
          "capnp-0.26.2" = "sha256-K7Loo9KhZ0wUY/NMrgu1WkftA4MBF2m43ZzCwVr0YAk=";
        };
      };
    in
    {
      packages = eachSystem (
        _system: pkgs:
        let
          scope = makeScope pkgs.newScope (
            extends self.overlays.default (scopeSelf: {
              mkSignedPackages = scopeSelf.callPackage ./autopen/nix/signed-packages { };

              testSignedPackages = recurseIntoAttrs (
                scopeSelf.callPackage ./autopen/nix/signed-packages/test-signed-packages.nix { }
              );

              pkgsLinux = makeScope pkgs.pkgsLinux.newScope (
                _scopeSelf: self.packages.${pkgs.pkgsLinux.stdenv.hostPlatform.system}
              );
            })
          );
        in
        {
          inherit (scope)
            autopen
            kmodigest
            ;
        }
      );

      overlays.default =
        final: _prev:
        let
          scope = makeScope final.newScope (_self: {
            inherit src cargoLock;
          });
        in
        {
          autopen = scope.callPackage ./autopen/nix/package.nix { };
          kmodigest = scope.callPackage ./kmodigest/nix/package.nix { };
        };

      checks = eachSystem (
        system: _pkgs:
        self.packages.${system}
        // concatMapAttrs (
          packageName: package:
          mapAttrs' (testName: test: {
            name = "${packageName}-${testName}";
            value = test;
          }) (package.tests or { })
        ) self.packages.${system}
        // devChecks.${system}
      );

      devShells = eachSystem (
        system: pkgs: {
          default = pkgs.mkShell {
            inputsFrom = attrValues devChecks.${system};

            packages = [
              pkgs.rust-analyzer
            ]
            ++ attrValues treefmtEval.${system}.config.build.programs;
          };
        }
      );

      formatter = eachSystem (system: _pkgs: treefmtEval.${system}.config.build.wrapper);
    };
}
