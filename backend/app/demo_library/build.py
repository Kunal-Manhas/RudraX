"""Build only the checked-in harmless demo executables. This never runs the output."""

import argparse
import os
from pathlib import Path
from subprocess import check_output, run


SOURCE = Path(__file__).resolve().with_name("source")
WINDOWS = ("hello-world", "encoded-config", "system-utility", "signature-test", "math-library")
TOOLCHAINS = {
    "windows": ("15.2.0", "x86_64-w64-mingw32", "2.45"),
    "linux": ("14.2.0", "x86_64-linux-gnu", "2.44"),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TOOLCHAINS)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    version, target, binutils = TOOLCHAINS[args.target]
    actual = (
        check_output(["gcc", "-dumpfullversion"], text=True).strip(),
        check_output(["gcc", "-dumpmachine"], text=True).strip(),
        check_output(["ld", "--version"], text=True).splitlines()[0].split()[-1],
    )
    if actual != (version, target, binutils):
        parser.error(f"Expected GCC {version} for {target} with GNU ld {binutils}. Found {actual}.")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "SOURCE_DATE_EPOCH": "0", "LC_ALL": "C"}
    flags = ["-O2", "-Wall", "-Wextra", "-Werror"]
    if args.target == "windows":
        for stem in WINDOWS:
            shared = stem == "math-library"
            mode = (["-shared", "-Wl,--entry,DllMain,--image-base,0x180000000"]
                    if shared else ["-Wl,--entry,mainCRTStartup"])
            artifact = output / (stem + (".dll" if shared else ".exe"))
            run(["gcc", *flags, "-nostdlib", "-Wl,--no-insert-timestamp", *mode,
                 str(SOURCE / (stem + ".c")), "-lkernel32", "-o", str(artifact)], env=env, check=True)
    else:
        run(["gcc", *flags, "-Wl,--build-id=none", "-rdynamic", str(SOURCE / "linux-utility.c"),
             "-o", str(output / "linux-utility.elf")], env=env, check=True)


if __name__ == "__main__":
    main()
