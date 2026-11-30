"""Build the shared PQC session code for the host and for the browser, using zig.

    python -m pip install ziglang==0.17.1
    python tools/pqc_build.py            # native library + tests, then dashboard/pqc.wasm
    python tools/pqc_build.py --test     # also run the native tests

One source tree (firmware/lib) serves ESP32, the host tools/tests and the dashboard.
No OpenSSL or Make is needed; zig supplies clang, libc and libc++ per target.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FN = ROOT / "firmware/lib/c-fn-dsa"
ML = ROOT / "firmware/lib/mlkem-native"
CORE = ROOT / "firmware/lib/pqc-proof/src"
BUILD = ROOT / "evidence/local/pqc-build"
WASM = ROOT / "dashboard/pqc.wasm"
DEFINES = ["-DMLK_CONFIG_PARAMETER_SET=512", "-DMLK_CONFIG_NAMESPACE_PREFIX=pqc_mlkem",
           "-DMLK_CONFIG_NO_RANDOMIZED_API", "-DMLK_CONFIG_SERIAL_FIPS202_ONLY",
           "-DFNDSA_AVX2=0", "-DFNDSA_SSE2=0", "-DFNDSA_NEON=0"]
INCLUDES = [f"-I{FN}", f"-I{ML}", f"-I{CORE}"]
C_SOURCES = sorted(p for p in FN.glob("*.c") if not p.name.startswith(("test", "speed"))) + [ML / "mlkem_native.c"]
CXX_SOURCES = [CORE / "pqc_crypto.cpp", CORE / "pqc_session.cpp", ROOT / "tools/session/native.cpp"]
# The C ABI used by tools/session/native.py and dashboard/pqc.js.
EXPORTS = ["ps_create", "ps_free", "ps_keypair", "ps_begin", "ps_retry", "ps_renewal_due",
           "ps_receive", "ps_encrypt", "ps_status", "ps_tick", "ps_reset", "malloc", "free"]
NATIVE_LIBRARY = BUILD / ("pqc-session.dll" if sys.platform == "win32" else "libpqc-session.so")
EXE = ".exe" if sys.platform == "win32" else ""


def zig(*args):
    subprocess.run([sys.executable, "-m", "ziglang", *map(str, args)], check=True)


def compile_all(target, folder, flags):
    folder.mkdir(parents=True, exist_ok=True)
    # Any header change rebuilds everything; otherwise only sources newer than their object.
    headers = max(p.stat().st_mtime for d in (FN, ML, CORE) for p in d.rglob("*.h"))
    jobs, objects = [], []
    for source in C_SOURCES + CXX_SOURCES:
        output = folder / (source.stem + ".o")
        objects.append(output)
        if output.exists() and output.stat().st_mtime > max(headers, source.stat().st_mtime):
            continue
        is_cxx = source.suffix == ".cpp"
        tool = "c++" if is_cxx else "cc"
        language = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function"] if is_cxx else ["-std=c11"]
        jobs.append((tool, *target, *flags, *language, *DEFINES, *INCLUDES, "-c", source, "-o", output))
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda job: zig(*job), jobs))
    return objects


def native(run_tests):
    objects = compile_all([], BUILD / "native", ["-O2", "-g"] + ([] if sys.platform == "win32" else ["-fPIC"]))
    system = ["-lbcrypt"] if sys.platform == "win32" else []
    zig("c++", "-shared", *objects, *system, "-o", NATIVE_LIBRARY)
    tests = {}
    for name in ("session_test", "ke_security_test", "crypto_test"):
        output = BUILD / (name.replace("_", "-") + EXE)
        zig("c++", "-O2", "-std=c++17", *DEFINES, *INCLUDES, ROOT / "tests" / f"{name}.cpp", *objects, *system, "-o", output)
        tests[name] = output
    if run_tests:
        subprocess.run([tests["session_test"]], check=True)
        subprocess.run([tests["ke_security_test"]], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, ROOT / "tests/test_crypto_vectors.py", tests["crypto_test"]], check=True)


def wasm():
    target = ["-target", "wasm32-wasi"]
    objects = compile_all(target, BUILD / "wasm", ["-O2"])
    exports = [f"-Wl,--export={name}" for name in EXPORTS]
    WASM.parent.mkdir(exist_ok=True)
    zig("c++", *target, "-mexec-model=reactor", "-O2", "-s", *objects, *exports,
        "-Wl,-z,stack-size=1048576", "-o", WASM)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--test", action="store_true", help="run native tests after building")
    parser.add_argument("--skip-wasm", action="store_true")
    args = parser.parse_args()
    native(args.test)
    if not args.skip_wasm:
        wasm()
    print(f"native: {NATIVE_LIBRARY.relative_to(ROOT)}" + ("" if args.skip_wasm else f"\nwasm: {WASM.relative_to(ROOT)}"))


if __name__ == "__main__":
    main()
