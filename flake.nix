{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";

  };

  outputs = inputs:
    inputs.flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import inputs.nixpkgs {inherit system;} ;
      in
        {
          packages.rooster = pkgs.rustPlatform.buildRustPackage {
            pname = "bridge";
            version = "0.1.0";
            src = ./. ;
            cargoLock.LockFile = ./Cargo.lock;
          };

          devShells.default = pkgs.mkShell {
            name = "Bridge's devShell";
            buildInputs = [
                pkgs.rustc
                pkgs.cargo
                pkgs.perl
                pkgs.pkg-config
                pkgs.openssl
            ];
            shellHook = ''
              echo "You are in Bridge's dev shell!"
            '';
          };
        }
    );
}