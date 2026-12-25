from datetime import datetime, timezone
import importlib.metadata as md
import importlib.util
import json
import random
import statistics
import string
import sys
import types
from pathlib import Path

RANDOM_SEED = 20260908
N_TRIALS = 30
LENGTHS_BYTES = [16, 64, 256, 1024]
ALPHABET = string.ascii_letters + string.digits

DEMO_SEED = "123456789"
DEMO_SEED_SEQUENCE = "ACGU" * 8
DEMO_SALT = b"salt_123"

SCRIPT_DIR = Path(__file__).resolve().parent
CODE_PATH = SCRIPT_DIR.parent / "ncrna" / "ncRNA3.5.py"
OUT_PATH = SCRIPT_DIR / "results_metadata_distinguishing.json"

def load_reference_module():
    if not CODE_PATH.is_file():
        raise RuntimeError("project implementation file is missing")
    mpl = types.ModuleType("matplotlib")
    pyplot = types.ModuleType("matplotlib.pyplot")
    mpl.pyplot = pyplot
    sys.modules.setdefault("matplotlib", mpl)
    sys.modules.setdefault("matplotlib.pyplot", pyplot)
    spec = importlib.util.spec_from_file_location("ncrna35_frozen", CODE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def derive_public_permutation(mod, plaintext: str, sub_matrix: dict):
    codons = mod.encode_plaintext_to_codons(plaintext)
    substituted = mod.substitute_codons(codons, sub_matrix)
    base_seq = "".join(substituted)
    structure = mod.linear_fold(base_seq)
    _, indices_order = mod.apply_rna_secondary_structure(substituted)
    return base_seq, structure, list(indices_order)

def run_worked_example(mod):
    m0 = "ACTION:ALLOW"
    m1 = "ACTION:BLOCK"
    assert len(m0) == len(m1) == 12

    challenges = []
    for b, chosen in enumerate((m0, m1)):
        pkg, sub_matrix, pi_obs = mod.encrypt(
            chosen, DEMO_SEED, DEMO_SEED_SEQUENCE, DEMO_SALT
        )
        roundtrip = mod.decrypt(
            pkg, DEMO_SEED, DEMO_SEED_SEQUENCE, DEMO_SALT, sub_matrix, pi_obs
        )
        assert roundtrip == chosen, "roundtrip decryption mismatch"

        seq0, struct0, pi0 = derive_public_permutation(mod, m0, sub_matrix)
        seq1, struct1, pi1 = derive_public_permutation(mod, m1, sub_matrix)

        assert list(pi_obs) == (pi0 if b == 0 else pi1)
        pi_distinct = pi0 != pi1
        if pi_distinct:
            guess = 0 if list(pi_obs) == pi0 else 1
        else:
            guess = -1

        diff_positions = [i for i, (a, c) in enumerate(zip(pi0, pi1)) if a != c]
        challenges.append(
            {
                "challenge_bit": b,
                "challenged_plaintext": chosen,
                "ciphertext_package_bytes": len(pkg),
                "adversary_guess": guess,
                "correct": guess == b,
                "roundtrip_ok": roundtrip == chosen,
            }
        )

    sub_matrix = mod.generate_codon_substitution_matrix(DEMO_SEED)
    seq0, struct0, pi0 = derive_public_permutation(mod, m0, sub_matrix)
    seq1, struct1, pi1 = derive_public_permutation(mod, m1, sub_matrix)
    diff_positions = [i for i, (a, c) in enumerate(zip(pi0, pi1)) if a != c]

    return {
        "description": (
            "12-byte (48-nt) equal-length candidate pair under the released "
            "demonstration parameters; adversary uses only (M0, M1) and public "
            "metadata (T, pi) without accessing the secret seed, salt, or key."
        ),
        "m0": m0,
        "m1": m1,
        "plaintext_bytes": len(m0),
        "n_codons": len(seq0) // 3,
        "n_nucleotides": len(seq0),
        "demo_sbox_seed": DEMO_SEED,
        "m0_structure": struct0,
        "m1_structure": struct1,
        "m0_bracket_count": sum(1 for c in struct0 if c in "()"),
        "m0_dot_count": struct0.count("."),
        "m1_bracket_count": sum(1 for c in struct1 if c in "()"),
        "m1_dot_count": struct1.count("."),
        "pi0": pi0,
        "pi1": pi1,
        "pi_distinct": pi0 != pi1,
        "first_diff_index": diff_positions[0] if diff_positions else None,
        "n_diff_positions": len(diff_positions),
        "diff_position_fraction": len(diff_positions) / len(pi0),
        "challenges": challenges,
        "all_challenges_distinguished": all(c["correct"] for c in challenges),
    }

def make_random_plaintext(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))

def make_single_byte_diff_pair(rng: random.Random, length: int):
    m0 = make_random_plaintext(rng, length)
    pos = rng.randrange(length)
    orig = m0[pos]
    replacement = rng.choice([c for c in ALPHABET if c != orig])
    m1 = m0[:pos] + replacement + m0[pos + 1 :]
    assert len(m0) == len(m1) == length and m0 != m1
    assert sum(a != b for a, b in zip(m0, m1)) == 1
    return m0, m1

def run_batch_arm(mod, rng: random.Random, mode: str):
    per_length = {}
    total_trials = 0
    total_distinct = 0
    total_correct = 0

    for length in LENGTHS_BYTES:
        n_distinct = 0
        n_correct = 0
        diff_fracs = []
        n_nt = None

        for _ in range(N_TRIALS):
            if mode == "random_distinct":
                m0 = make_random_plaintext(rng, length)
                m1 = make_random_plaintext(rng, length)
                while m1 == m0:
                    m1 = make_random_plaintext(rng, length)
            elif mode == "single_byte_diff":
                m0, m1 = make_single_byte_diff_pair(rng, length)
            else:
                raise ValueError(f"unknown mode: {mode}")

            sbox_seed = str(rng.getrandbits(64))
            seed_seq = "".join(rng.choice("ACGU") for _ in range(32))
            salt = bytes(rng.getrandbits(8) for _ in range(8))
            b = rng.randint(0, 1)
            chosen = m0 if b == 0 else m1

            _, sub_matrix, pi_obs = mod.encrypt(chosen, sbox_seed, seed_seq, salt)
            pi_obs = list(pi_obs)

            _, _, pi0 = derive_public_permutation(mod, m0, sub_matrix)
            _, _, pi1 = derive_public_permutation(mod, m1, sub_matrix)

            assert pi_obs == (pi0 if b == 0 else pi1), "determinism assertion failed"
            n_nt = len(pi0)

            distinct = pi0 != pi1
            if distinct:
                n_distinct += 1
                guess = 0 if pi_obs == pi0 else 1
            else:
                guess = rng.randint(0, 1)

            if guess == b:
                n_correct += 1

            diff_frac = sum(a != c for a, c in zip(pi0, pi1)) / len(pi0)
            diff_fracs.append(diff_frac)

        acc = n_correct / N_TRIALS
        per_length[str(length)] = {
            "plaintext_bytes": length,
            "n_nucleotides": n_nt,
            "n_trials": N_TRIALS,
            "n_distinct_permutations": n_distinct,
            "distinct_permutation_rate": n_distinct / N_TRIALS,
            "n_correct": n_correct,
            "distinguishing_accuracy": acc,
            "empirical_advantage": abs(2.0 * acc - 1.0),
            "pi_diff_fraction_mean": statistics.fmean(diff_fracs),
            "pi_diff_fraction_std": statistics.stdev(diff_fracs),
            "pi_diff_fraction_min": min(diff_fracs),
            "pi_diff_fraction_max": max(diff_fracs),
        }
        total_trials += N_TRIALS
        total_distinct += n_distinct
        total_correct += n_correct

    overall_acc = total_correct / total_trials
    return {
        "mode": mode,
        "lengths_bytes": LENGTHS_BYTES,
        "trials_per_length": N_TRIALS,
        "total_trials": total_trials,
        "total_distinct_permutations": total_distinct,
        "overall_distinct_permutation_rate": total_distinct / total_trials,
        "total_correct": total_correct,
        "overall_distinguishing_accuracy": overall_acc,
        "overall_empirical_advantage": abs(2.0 * overall_acc - 1.0),
        "per_length": per_length,
    }

def main():
    mod = load_reference_module()
    rng = random.Random(RANDOM_SEED)

    worked = run_worked_example(mod)
    arm_random = run_batch_arm(mod, rng, "random_distinct")
    arm_1byte = run_batch_arm(mod, rng, "single_byte_diff")

    versions = {}
    for pkg in ("pycryptodome", "numpy"):
        try:
            versions[pkg] = md.version(pkg)
        except md.PackageNotFoundError:
            versions[pkg] = "unknown"

    results = {
        "meta": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "experiment": "chosen-plaintext distinguishing via public permutation metadata",
            "random_seed": RANDOM_SEED,
            "trials_per_length": N_TRIALS,
            "lengths_bytes": LENGTHS_BYTES,
            "versions": versions,
            "adversary_inputs": [
                "candidate plaintexts (M0, M1) of equal length",
                "publicly transmitted codon substitution map T",
                "publicly transmitted permutation indices pi",
                "public encoding, greedy pairing, and permutation routines",
            ],
            "secret_inputs_used_by_adversary": [],
        },
        "arm1_worked_example": worked,
        "arm2_random_equal_length_pairs": arm_random,
        "arm3_single_byte_diff_pairs": arm_1byte,
        "conclusion": {
            "public_pi_distinguishes_equal_length_plaintexts_without_key": (
                worked["all_challenges_distinguished"]
                and arm_random["overall_distinct_permutation_rate"] > 0.9
            ),
            "complete_package_ind_cpa_satisfied": False,
        },
    }

    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("=" * 68)
    print("Public Metadata Chosen-Plaintext Distinguishing Experiment")
    print("=" * 68)
    print(
        f"[Arm 1] Worked example ({worked['m0']} vs {worked['m1']}, "
        f"{worked['n_nucleotides']} nt): "
        f"brackets={worked['m0_bracket_count']} vs {worked['m1_bracket_count']}, "
        f"pi_distinct={worked['pi_distinct']}, "
        f"diff_pos={worked['n_diff_positions']}/{worked['n_nucleotides']} "
        f"(first diff idx={worked['first_diff_index']}), "
        f"distinguished_both={worked['all_challenges_distinguished']}"
    )
    for label, arm in [
        ("Arm 2 random pairs", arm_random),
        ("Arm 3 1-byte diff ", arm_1byte),
    ]:
        print(
            f"[{label}] overall distinct={arm['total_distinct_permutations']}/{arm['total_trials']} "
            f"({arm['overall_distinct_permutation_rate']:.1%}), "
            f"accuracy={arm['total_correct']}/{arm['total_trials']} "
            f"({arm['overall_distinguishing_accuracy']:.1%}), "
            f"advantage={arm['overall_empirical_advantage']:.4f}"
        )
        for k, row in arm["per_length"].items():
            print(
                f"    {int(k):4d} B ({row['n_nucleotides']:4d} nt): "
                f"distinct={row['n_distinct_permutations']:2d}/{row['n_trials']}, "
                f"acc={row['n_correct']:2d}/{row['n_trials']} ({row['distinguishing_accuracy']:.1%}), "
                f"pi_diff_frac={row['pi_diff_fraction_mean']:.3f} +/- {row['pi_diff_fraction_std']:.3f}"
            )
    print(f"Written: {OUT_PATH}")

if __name__ == "__main__":
    main()
