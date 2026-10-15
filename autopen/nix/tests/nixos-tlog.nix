{
  lib,
  config,
  ...
}:

let
  autopen = config.tests.autopen.package;

  logSigningKey = autopen.signingKey.import {
    name = "autopen-test-mldsa44";
    path = ./test-mldsa44-signing-key.bin;
  };

  signingKeyWrite = autopen.signingKey.import {
    name = "autopen-test-tlog-write";
    path =
      config.node.pkgs.runCommand "autopen-test-tlog-write-signing-key.bin"
        {
          nativeBuildInputs = [ autopen ];
          inherit logSigningKey;
          signingKey = autopen.testSigningKey;
          strictDeps = true;
          __structuredAttrs = true;
        }
        ''
          autopen signing-key tlog create \
            --origin autopen.test/log \
            --url file:///var/lib/autopen-tlog/log/ \
            --log-signing-key "$logSigningKey" \
            --signing-key "$signingKey" \
            --output "$out"
        '';
  };

  signingKeyRead = autopen.signingKey.import {
    name = "autopen-test-tlog-read";
    path =
      config.node.pkgs.runCommand "autopen-test-tlog-read-signing-key.bin"
        {
          nativeBuildInputs = [ autopen ];
          logVerificationKey = logSigningKey.verificationKey;
          inherit (autopen.testSigningKey) verificationKey;
          strictDeps = true;
          __structuredAttrs = true;
        }
        ''
          autopen signing-key tlog create \
            --origin autopen.test/log \
            --url file:///var/lib/autopen-tlog/log/ \
            --log-verification-key "$logVerificationKey" \
            --verification-key "$verificationKey" \
            --output "$out"
        '';
  };

  inherit (config.tests.autopen) logSource;

  tessera-fsck =
    { buildGoModule, fetchFromGitHub }:
    buildGoModule {
      pname = "tessera-fsck";
      version = "1.0.4-unstable-2026-12-14";

      src = fetchFromGitHub {
        owner = "transparency-dev";
        repo = "tessera";
        rev = "89fbe107a89eb811315fd1edd5920e3fb3d5bf3a";
        hash = "sha256-No5ToGyOQRU0TFjcIKygh2qiDc6X1ILIFJEame3eN8Y=";
      };

      vendorHash = "sha256-Tx/L0HD2YVZ/SY2KZRUxFNt983g0Z/L2bpUQrM0kUQo=";

      subPackages = [ "cmd/fsck" ];

      postInstall = ''
        mv -- "$out/bin/fsck" "$out/bin/tessera-fsck"
      '';
    };
in

{
  options = {
    tests.autopen = {
      logSource = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
      };
    };
  };

  config = {
    tests.autopen = {
      name = "tlog-${if logSource == null then "write" else "read"}";
      signingKey = if logSource == null then signingKeyWrite else signingKeyRead;
    };

    nodes.machine = { pkgs, ... }: {
      systemd.services.autopen = {
        serviceConfig = {
          StateDirectory = "autopen-tlog";
          ExecStartPre = lib.concatStringsSep " " (
            if logSource == null then
              [
                (lib.getExe autopen)
                "signing-key"
                "tlog"
                "initialize-log"
                "--signing-key"
                "\${CREDENTIALS_DIRECTORY}/signing-key"
              ]
            else
              [
                "+${lib.getExe' pkgs.coreutils "cp"}"
                "-a"
                "--no-clobber"
                "${logSource}/log"
                "\${STATE_DIRECTORY}/"
              ]
          );
        };
      };

      environment.systemPackages = [
        autopen
        (pkgs.callPackage tessera-fsck { })
      ];
    };

    testScript = lib.mkAfter ''
      # Ensure that we test rolling over full tiles.
      machine.succeed(r"""
          while read -r i; do
            autopen sign \
              --signing-key ${config.tests.autopen.signingKey} \
              --output message.sig \
              <(printf 'test %d\n' "$i")
          done < <(seq 512)
      """)

      # Ensure that unlogged messages fail when reading.
      ${lib.optionalString (logSource != null) ''
        machine.fail(
            "autopen sign"
            " --signing-key ${config.tests.autopen.signingKey}"
            " --output bad.sig"
            " <(printf 'forged message\n')"
        )
      ''}

      # Check the log against Tessera.
      machine.succeed(
          "autopen signing-key tlog get-log-vkey"
          " --signing-key ${config.tests.autopen.signingKey}"
          " --output log-vkey"
      )
      machine.succeed(
          "tessera-fsck"
          " -storage_url=file:///var/lib/autopen-tlog/log/"
          " -public_key=log-vkey"
          " -ui=false"
          " -slog_level=-4"
      )

      machine.copy_from_machine("/var/lib/autopen-tlog/log", "")
    '';
  };
}
