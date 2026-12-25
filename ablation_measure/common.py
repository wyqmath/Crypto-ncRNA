import importlib.metadata
import importlib.util
import os
import random
import sys
import types
from pathlib import Path

os.environ['OMP_NUM_THREADS'] = '1'
os.environ['OPENBLAS_NUM_THREADS'] = '1'
os.environ['MKL_NUM_THREADS'] = '1'

RANDOM_SEED = 20260910

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CODE_PATH = PROJECT_ROOT / "ncrna" / "ncRNA3.5.py"
OUT_PATH = Path(__file__).resolve().parent / "results.json"

EXPECTED_VERSIONS = {"pycryptodome": "3.23.0", "numpy": "2.4.6"}

KDF_DKLEN = 32
KDF_ITERATIONS = 100000
SALT = b'ablation_salt_01'
SEED_SEQUENCE_LEN = 32
ACGU = 'ACGU'
SBOX_SEED_BASE = "123456789"
SBOX_SEED_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz'
BASE64_ALPHABET_FOR_PLAINTEXT = None

FROZEN_MODULE_NAME = "ncrna35_frozen_ablation"

def assert_environment():
    import Crypto
    import numpy as np

    actual = {'pycryptodome': Crypto.__version__, 'numpy': np.__version__}
    for pkg, want in EXPECTED_VERSIONS.items():
        assert actual[pkg] == want, (
            f"{pkg} version mismatch: expected {want}, got {actual[pkg]}"
        )
    print(f"[ENV] pycryptodome={actual['pycryptodome']}, numpy={actual['numpy']}")
    return actual

def set_threading_environment():
    for k in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
        os.environ[k] = '1'
    print("[ENV] Threading: OMP/OPENBLAS/MKL_NUM_THREADS=1")

def load_reference_module():
    if not CODE_PATH.is_file():
        raise RuntimeError("project implementation file is missing")
    mpl = types.ModuleType("matplotlib")
    pyplot = types.ModuleType("matplotlib.pyplot")
    mpl.pyplot = pyplot
    sys.modules.setdefault("matplotlib", mpl)
    sys.modules.setdefault("matplotlib.pyplot", pyplot)
    code_dir = str(CODE_PATH.parent)
    if code_dir not in sys.path:
        sys.path.insert(0, code_dir)
    spec = importlib.util.spec_from_file_location(FROZEN_MODULE_NAME, CODE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def pbkdf2(seed_sequence, salt):
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Hash import SHA256
    return PBKDF2(seed_sequence, salt, dkLen=KDF_DKLEN, count=KDF_ITERATIONS,
                  hmac_hash_module=SHA256)

def derive_base_material(rng=None):
    if rng is None:
        rng = random.Random(RANDOM_SEED)
    seed_sequence_base = ''.join(rng.choice(ACGU) for _ in range(SEED_SEQUENCE_LEN))
    k_base = pbkdf2(seed_sequence_base, SALT)
    return seed_sequence_base, SALT, k_base, rng

def single_base_substitution(rng, seq, alphabet):
    pos = rng.randrange(len(seq))
    orig = seq[pos]
    new = rng.choice(alphabet)
    while new == orig:
        new = rng.choice(alphabet)
    return seq[:pos] + new + seq[pos + 1:], pos, orig, new

def bit_flip_ratio(bytes_a, bytes_b):
    assert len(bytes_a) == len(bytes_b), (
        f"length mismatch for bit flip ratio: {len(bytes_a)} vs {len(bytes_b)}"
    )
    n_bits = 8 * len(bytes_a)
    if n_bits == 0:
        return 0.0
    xor = int.from_bytes(bytes_a, 'big') ^ int.from_bytes(bytes_b, 'big')
    return xor.bit_count() / n_bits

def stats(values, unit=None):
    import numpy as np
    arr = np.asarray(list(values), dtype=float)
    if arr.size == 0:
        raise ValueError("stats() on empty collection")
    out = {
        'n': int(arr.size),
        'mean': float(arr.mean()),
        'std': float(arr.std(ddof=1)) if arr.size > 1 else 0.0,
        'min': float(arr.min()),
        'max': float(arr.max()),
        'all_values': [float(v) for v in arr],
    }
    if unit is not None:
        out['unit'] = unit
    return out

def meta_block(versions, extra=None):
    from datetime import datetime, timezone

    meta = {
        'timestamp_utc': datetime.now(timezone.utc).isoformat(),
        'purpose': 'component ablation measurements',
        'random_seed': RANDOM_SEED,
        'std_ddof': 1,
        'threads_env': {
            k: os.environ.get(k, '')
            for k in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS')
        },
        'versions': versions,
        'nonce_policy': None,
        'trial_count_declaration': None,
    }
    if extra:
        meta.update(extra)
    return meta
