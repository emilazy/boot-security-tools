{
  lib,
  rustPlatform,

  src,
  cargoLock,
}:

rustPlatform.buildRustPackage {
  pname = "kmodigest";
  version = "0.2.0";

  inherit src cargoLock;

  buildAndTestSubdir = "kmodigest";

  useNextest = true;

  cargoTestFlags = [ "--max-fail=all" ];

  strictDeps = true;

  __structuredAttrs = true;

  meta = {
    description = "Tool to produce deterministic Linux kernel module signatures and certificates";
    homepage = "https://github.com/emilazy/boot-security-tools/tree/kmodigest";
    license = lib.licenses.blueOak100;
    sourceProvenance = [ lib.sourceTypes.fromSource ];
    teams = [ lib.teams.boot-security ];
    mainProgram = "kmodigest";
  };
}
