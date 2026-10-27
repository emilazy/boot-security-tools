{
  lib,
  config,
  hostPkgs,
  ...
}:

let
  autopen = config.tests.autopen.package;

  canokey-usbip =
    {
      canokey-usbip,
      fetchFromGitHub,
      pkg-config,
      git,
      python3,
    }:
    let
      canokeyCore = fetchFromGitHub {
        owner = "canokeys";
        repo = "canokey-core";
        rev = "a349b268e12953dd85169e9649091c4f91ce7c68";
        fetchSubmodules = true;
        hash = "sha256-nVjOIwt+SzUrxSagCsAPT7+nlIWEJhnaAqyi37cXI0Q=";
      };
    in
    canokey-usbip.overrideAttrs (prev: {
      version = "0-unstable-2026-10-29";

      src = prev.src.override {
        rev = "8b972d05995471f54b35d16404aa90a7e8a85b9f";
        hash = "sha256-l5Skh5+Vp3OLCD0e9x5FTizaHFriAQXliHYxtsJ83Hc=";
      };

      nativeBuildInputs = prev.nativeBuildInputs or [ ] ++ [
        pkg-config
        git
        (python3.withPackages (ps: [
          ps.jsonschema
          ps.jinja2
        ]))
      ];

      postPatch = ''
        rm -rf canokey-core
        cp -R ${canokeyCore} canokey-core
        chmod -R u+w canokey-core
        patch -d canokey-core -p1 < compat/patches/core-3.1.0-fabrication.patch
      '';

      cmakeFlags = prev.cmakeFlags or [ ] ++ [
        (lib.cmakeFeature "CANOKEY_CORE_SHA" canokeyCore.rev)
        (lib.cmakeFeature "CANOKEY_FIRMWARE_VERSION" "3.1.2")
        (lib.cmakeFeature "CANOKEY_VERSIONS_FILE" (
          lib.toFile "canokey-versions.cmake" ''
            set(CANOKEY_FIDO_FIRMWARE_VERSION 0)
            set(CANOKEY_CTAPHID_DEVICE_VERSION "0.0.0")
            set(CANOKEY_USB_BCD_DEVICE 0x0000)
            set(CANOKEY_PIV_VERSION "5.7.4")
            set(CANOKEY_OATH_VERSION "6.0.0")
          ''
        ))
      ];
    });

  canokeyModule = { pkgs, ... }: {
    services.pcscd.enable = true;

    systemd.services.canokey-usbip = {
      wants = [ "modprobe@vhci_hcd.service" ];
      after = [ "modprobe@vhci_hcd.service" ];
      wantedBy = [ "autopen.service" ];
      before = [ "autopen.service" ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${
          lib.getExe (pkgs.callPackage canokey-usbip { })
        } \${STATE_DIRECTORY}/device.lfs 3240 touch";
        ExecStartPost = [
          "+${lib.getExe' pkgs.linuxPackages.usbip "usbip"} attach --remote 127.0.0.1 --busid 1-1"
          "udevadm wait /sys/bus/usb/devices/2-1:1.2"
        ];

        StateDirectory = "canokey-usbip";
        DynamicUser = true;
      };
    };
  };

  provisionedCanokey = hostPkgs.testers.runNixOSTest {
    name = "autopen-provisioned-canokey";

    nodes.machine = { pkgs, ... }: {
      imports = [ canokeyModule ];

      environment.systemPackages = [
        autopen
        pkgs.yubico-piv-tool
      ];
    };

    testScript = ''
      machine.start_job("canokey-usbip.service")
      machine.wait_for_unit("pcscd.socket")
      machine.succeed(
          "yubico-piv-tool"
          " --reader=Canokey"
          " --action=set-mgm-key"
          " --new-key-algo=AES192"
          " --new-key=e2ca6975fddc4d9b2188f4eec34d3c94064c9bd5f8836bcd"
      )
      machine.succeed(
          "yubico-piv-tool"
          " --reader=Canokey"
          " --action=change-pin"
          " --pin=123456"
          " --new-pin=72481146"
      )
      machine.succeed(
          "autopen signing-key yubikey rsa3072-pkcs1-sha256 generate"
          " --serial 0"
          " --pin 72481146"
          " --slot 9c"
          " --management-key e2ca6975fddc4d9b2188f4eec34d3c94064c9bd5f8836bcd"
          " --output signing-key.bin"
      )
      machine.stop_job("canokey-usbip.service")
      machine.copy_from_machine("signing-key.bin", "")
      machine.copy_from_machine("/var/lib/private/canokey-usbip", "")
    '';
  };
in

{
  tests.autopen = {
    name = "canokey";

    signingKey = autopen.signingKey.import {
      name = "autopen-test-canokey";
      path = "${provisionedCanokey}/signing-key.bin";
    };
  };

  nodes.machine = { pkgs, ... }: {
    imports = [ canokeyModule ];

    systemd.services.autopen.serviceConfig.RestrictAddressFamilies = [ "AF_UNIX" ];

    systemd.services.canokey-usbip.serviceConfig.ExecStartPre = lib.concatStringsSep " " [
      (lib.getExe' pkgs.coreutils "cp")
      "-R"
      "--no-clobber"
      "--no-preserve=mode"
      "${provisionedCanokey}/canokey-usbip/."
      "\${STATE_DIRECTORY}/"
    ];
  };
}
