{
  description = "Runewarp ingress tunneling CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems =
        f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);

      # Clean Git and GitHub inputs provide self.rev. Dirty local trees fall back
      # to their parent commit so local -dev builds still satisfy build.rs.
      buildCommit =
        if self ? rev then
          self.rev
        else if self ? dirtyRev then
          nixpkgs.lib.removeSuffix "-dirty" self.dirtyRev
        else
          "";

      mkRunewarp =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = cargoToml.package.name;
          version = cargoToml.package.version;

          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./build.rs
              ./src
              ./benches
            ];
          };

          cargoLock = {
            lockFile = ./Cargo.lock;
            # Refresh this hash in the same change whenever the runewarp/h3 fork commit bumps.
            outputHashes = {
              "h3-0.0.8" = "sha256-TVSpZEK4zivbPegMC0/5FawgQDDHsNLa4yG0XwYMvZI=";
            };
          };

          cargoBuildFlags = [
            "--bin"
            "runewarp"
          ];

          RUNEWARP_BUILD_COMMIT = buildCommit;

          # nixpkgs' cargo setup hook exports AWS_LC_SYS_USE_SYSTEM=1, overriding derivation env. Reset it
          # before the build so aws-lc-sys builds its bundled AWS-LC, as every other distribution path does.
          preBuild = ''
            export AWS_LC_SYS_USE_SYSTEM=0
          '';

          # CI already runs the Rust test suite; flake checks cover the build and --version smoke.
          doCheck = false;

          meta = {
            description = cargoToml.package.description;
            homepage = cargoToml.package.homepage;
            license = pkgs.lib.licenses.asl20;
            mainProgram = "runewarp";
            platforms = systems;
          };
        };

      expectedVersion =
        if nixpkgs.lib.hasSuffix "-dev" cargoToml.package.version then
          "runewarp ${cargoToml.package.version} (${builtins.substring 0 12 buildCommit})"
        else
          "runewarp ${cargoToml.package.version}";
    in
    {
      packages = forAllSystems (
        _system: pkgs: rec {
          runewarp = mkRunewarp pkgs;
          default = runewarp;
        }
      );

      apps = forAllSystems (
        system: _pkgs: rec {
          runewarp = {
            type = "app";
            program = "${self.packages.${system}.runewarp}/bin/runewarp";
          };
          default = runewarp;
        }
      );

      checks = forAllSystems (
        system: pkgs:
        let
          runewarp = self.packages.${system}.runewarp;
        in
        {
          package = runewarp;
          version = pkgs.runCommand "runewarp-version-check" { } ''
            actual="$(${runewarp}/bin/runewarp --version)"
            expected=${pkgs.lib.escapeShellArg expectedVersion}
            if [ "$actual" != "$expected" ]; then
              echo "expected: $expected" >&2
              echo "actual:   $actual" >&2
              exit 1
            fi
            touch "$out"
          '';
        }
      );
    };
}
