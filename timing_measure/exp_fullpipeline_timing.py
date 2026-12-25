import contextlib
import io
import json
import os
import sys
import types
import importlib.util
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (assert_environment, set_threading_environment, timeit,
                    RANDOM_SEED)

import numpy as np
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CODE_PATH = PROJECT_ROOT / "ncrna" / "ncRNA3.5.py"
FROZEN_MODULE_NAME = "ncrna35_frozen_fullpipe"

DATA_LENGTHS = [50, 100, 500, 1000, 5000, 10000, 50000, 100000]
SBOX_SEED = "123456789"
SEED_SEQUENCE = "ACGU" * 8
SALT = b"salt_123"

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

def main():
    print("=" * 60)
    print("Companion experiment: Crypto-ncRNA full-pipeline per-message timing")
    print("=" * 60)

    set_threading_environment()
    assert_environment()
    np.random.seed(RANDOM_SEED)

    mod = load_reference_module()
    key = mod.generate_dynamic_key_from_biological_data(SEED_SEQUENCE, SALT)
    matrix = mod.generate_codon_substitution_matrix(SBOX_SEED)
    print("[SETUP] key = PBKDF2-HMAC-SHA256(seed_sequence, salt, dkLen=32, count=1e5) -- pre-generated")
    print("[SETUP] substitution matrix from seed '123456789' -- pre-generated")

    results = {
        'meta': {
            'experiment': 'Crypto-ncRNA full-pipeline per-message cost (key establishment excluded)',
            'random_seed': RANDOM_SEED,
            'repeats': 30,
            'warmup': 3,
            'data_lengths': DATA_LENGTHS,
            'sbox_seed': SBOX_SEED,
            'seed_sequence_length_nt': len(SEED_SEQUENCE),
            'key_derivation': 'PBKDF2-HMAC-SHA256(seed_sequence, salt, dkLen=32, count=1e5) - '
                              'pre-generated OUTSIDE the timed region (identical policy to '
                              'exp2_per_message_operations.py for all three schemes)',
            'timing_scope_encrypt': 'encode_plaintext_to_codons -> substitute_codons -> '
                                    'apply_rna_secondary_structure (structure prediction + '
                                    'permutation) -> cha_encrypt (fresh random 8-byte nonce drawn '
                                    'inside the timed region, identical nonce policy to the '
                                    'Table S3 cipher-layer column) -> add_checksum (SHA-256 over '
                                    'nonce||ciphertext)',
            'timing_scope_decrypt': 'verify_and_remove_checksum -> cha_decrypt -> '
                                    'inverse_rna_secondary_structure -> inverse_substitute_codons '
                                    '-> decode_codons_to_plaintext',
            'statistic': 'median over 30 trials, std ddof=1, all_times retained',
            'plaintext_generation': 'random printable ASCII (string.ascii_letters + string.digits), '
                                    'one fixed plaintext per length via random.Random(20260909 + '
                                    'length_index), generated OUTSIDE the timed region; exp2 uses '
                                    'os.urandom but the frozen encoder requires str, and the '
                                    'encoding/folding cost is length-driven'
        },
        'measurements': {}
    }

    import random
    import string
    plaintext_alphabet = string.ascii_letters + string.digits
    for li, data_len in enumerate(DATA_LENGTHS):
        rng = random.Random(RANDOM_SEED + li)
        plaintext = ''.join(rng.choice(plaintext_alphabet) for _ in range(data_len))

        def full_encrypt():
            codon_sequence = mod.encode_plaintext_to_codons(plaintext)
            substituted = mod.substitute_codons(codon_sequence, matrix)
            structured, indices_order = mod.apply_rna_secondary_structure(substituted)
            data_to_encrypt = ''.join(structured)
            encrypted = mod.cha_encrypt(data_to_encrypt, key)
            return mod.add_checksum(encrypted), indices_order

        enc_stats = timeit(full_encrypt, repeats=30, warmup=3)

        package, indices_order = full_encrypt()
        with contextlib.redirect_stdout(io.StringIO()):
            enc_data = mod.verify_and_remove_checksum(package)

            def full_decrypt():
                codon_seq = mod.cha_decrypt(enc_data, key)
                unfolded = mod.inverse_rna_secondary_structure(codon_seq, indices_order)
                original_codons = mod.inverse_substitute_codons(unfolded, matrix)
                return mod.decode_codons_to_plaintext(original_codons)

            recovered = full_decrypt()
            if recovered != plaintext:
                raise RuntimeError(f"full-pipeline round-trip mismatch at length {data_len}")

            dec_stats = timeit(full_decrypt, repeats=30, warmup=3)
        n_codons = len(mod.encode_plaintext_to_codons(plaintext))
        print(f"  {data_len:6d} bytes: enc={enc_stats['median']*1000:.4f} ms, "
              f"dec={dec_stats['median']*1000:.4f} ms "
              f"(roundtrip OK; {n_codons} codons, package={len(package)} B)")

        results['measurements'][f'ncRNA_fullpipeline_{data_len}'] = {
            'data_length': data_len,
            'algorithm': 'Crypto-ncRNA (full pipeline, key establishment excluded)',
            'n_codon_symbols': n_codons,
            'package_length_bytes': len(package),
            'roundtrip_ok': True,
            'encryption': enc_stats,
            'decryption': dec_stats
        }

    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               'results_fullpipeline.json')
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\n[OUTPUT] results saved to: {output_path}")
    print("=" * 60)

if __name__ == '__main__':
    main()
