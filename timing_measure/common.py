import os
import time
import importlib.metadata

RANDOM_SEED = 20260909

def assert_environment():
    import Crypto
    import numpy as np

    pycryptodome_ver = Crypto.__version__
    numpy_ver = np.__version__

    assert pycryptodome_ver == '3.23.0', f"pycryptodome version mismatch: expected 3.23.0, got {pycryptodome_ver}"
    assert numpy_ver == '2.4.6', f"numpy version mismatch: expected 2.4.6, got {numpy_ver}"

    print(f"[ENV] pycryptodome={pycryptodome_ver}, numpy={numpy_ver}")

def set_threading_environment():
    os.environ['OMP_NUM_THREADS'] = '1'
    os.environ['OPENBLAS_NUM_THREADS'] = '1'
    os.environ['MKL_NUM_THREADS'] = '1'
    print(f"[ENV] Threading: OMP/OPENBLAS/MKL_NUM_THREADS=1")

def timeit(func, args=(), kwargs=None, repeats=30, warmup=3):
    if kwargs is None:
        kwargs = {}

    for _ in range(warmup):
        func(*args, **kwargs)

    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        func(*args, **kwargs)
        elapsed = time.perf_counter() - start
        times.append(elapsed)

    import numpy as np
    times_arr = np.array(times)

    return {
        'median': float(np.median(times_arr)),
        'mean': float(np.mean(times_arr)),
        'std': float(np.std(times_arr, ddof=1)),
        'min': float(np.min(times_arr)),
        'max': float(np.max(times_arr)),
        'all_times': times
    }

def get_package_version(package_name):
    try:
        return importlib.metadata.version(package_name)
    except:
        return 'Unknown'
