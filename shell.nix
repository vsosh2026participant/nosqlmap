{pkgs ?
  import <nixpkgs> {
    overlays = [
      (import (builtins.fetchTarball "https://github.com/oxalica/rust-overlay/archive/master.tar.gz"))
    ];
  }}: let
  packages = with pkgs; [
    (rust-bin.nightly.latest.default.override {
      extensions = ["rust-analyzer" "rust-src"];
      targets = ["wasm32-wasip2"];
    })

    just

    watchexec
    cargo-udeps
    cargo-audit
    sqlmap

    (python3.withPackages (ps:
      with ps; [
        matplotlib
        pandas
        tabulate
      ]))
  ];

  libraries = with pkgs; [
    pkg-config
    openssl
  ];
in
  with pkgs;
    mkShell {
      name = "nosqlmap";
      buildInputs = packages ++ libraries;

      DIRENV_LOG_FORMAT = "";
      LD_LIBRARY_PATH = "${lib.makeLibraryPath libraries}:$LD_LIBRARY_PATH";
    }
