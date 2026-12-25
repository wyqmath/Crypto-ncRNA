import importlib.util
import os
import sys
import types
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CODE_PATH = PROJECT_ROOT / "ncrna" / "ncRNA3.5.py"
OUT_PATH = Path(__file__).resolve().parent / "results.json"
RANDOM_SEED = 20260908

EXPECTED_VERSIONS = {"pycryptodome": "3.23.0", "numpy": "2.4.6"}

DEMO_SEED = "123456789"
DEMO_SEED_SEQUENCE = "ACGU" * 8
DEMO_SALT = b"salt_123"
DEMO_PLAINTEXT = (
    "Hello, World! This is a test of the encryption algorithm based on ncRNA."
)

ACGU_BYTES = frozenset(b"ACGU")
JULIAN_YEAR_S = 31_557_600.0

def assert_environment():
    import importlib.metadata as md

    actual = {p: md.version(p) for p in EXPECTED_VERSIONS}
    for pkg, want in EXPECTED_VERSIONS.items():
        if actual[pkg] != want:
            raise RuntimeError(f"{pkg}=={actual[pkg]} != pinned {want}")
    return actual

def load_reference_module():
    if not CODE_PATH.is_file():
        raise RuntimeError("project implementation file is missing")
    mpl = types.ModuleType("matplotlib")
    pyplot = types.ModuleType("matplotlib.pyplot")
    mpl.pyplot = pyplot
    sys.modules.setdefault("matplotlib", mpl)
    sys.modules.setdefault("matplotlib.pyplot", pyplot)
    spec = importlib.util.spec_from_file_location("ncrna35_reference", CODE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def codon_alphabet_valid(material: bytes) -> bool:
    for b in material:
        if b not in ACGU_BYTES:
            return False
    return True

def timeit(func, repeats=30, warmup=3):
    import statistics
    import time

    for _ in range(warmup):
        func()
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        func()
        samples.append(time.perf_counter() - t0)
    return {
        "median_s": statistics.median(samples),
        "mean_s": statistics.fmean(samples),
        "std_s": statistics.stdev(samples),
        "min_s": min(samples),
        "repeats": repeats,
    }

def meta_block(versions):
    import platform
    from datetime import datetime, timezone

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": RANDOM_SEED,
        "python": platform.python_version(),
        "versions": versions,
        "threads_env": {
            k: os.environ.get(k, "")
            for k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")
        },
    }
