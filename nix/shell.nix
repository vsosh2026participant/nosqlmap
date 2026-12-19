{
  perSystem = {
    pkgs,
    toolchain,
    ...
  }: {
    devShells.default = let
      packages = with pkgs; [
        git

        toolchain

        just

        watchexec
        cargo-audit
        cargo-expand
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
        };
  };
}
