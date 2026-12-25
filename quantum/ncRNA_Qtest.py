import numpy as np
import csv

def save_qubo(matrix, filename):
    clipped = np.clip(matrix, -128, 127).astype(int)
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerows(clipped)
    print(f"File generated: {filename}")

def generate_ncRNA_LWE(n=5, bits=5):
    size = n * bits
    Q = np.zeros((size, size))

    diag_base = -128
    band_value = 88
    decay = 0.5

    for i in range(size):
        Q[i,i] = diag_base + 4 * (i % bits)

        for offset in [1, bits]:
            if i + offset < size:
                val = int(band_value * (decay ** (offset//bits)))
                Q[i, i+offset] = val
                Q[i+offset, i] = val

    return Q

def generate_RSA_factorization(prime_bits=50):
    size = 100
    Q = np.zeros((size, size))

    np.fill_diagonal(Q, -128)

    for i in range(50):
        for j in range(50):
            Q[i, 50+j] = 64
            Q[50+j, i] = 64

    return np.clip(Q, -128, 127)

def generate_AES_keysearch(key_bits=256):
    Q = np.diag([-128]*key_bits)

    for i in range(0, key_bits, 8):
        Q[i:i+8, i:i+8] += 32

    return np.clip(Q, -128, 127)

if __name__ == "__main__":
    qubo_ncRNA = generate_ncRNA_LWE(n=5, bits=5)
    qubo_RSA = generate_RSA_factorization()
    qubo_AES = generate_AES_keysearch()

    save_qubo(qubo_ncRNA, "ncRNA_LWE_25x25.csv")
    save_qubo(qubo_RSA, "RSA_100bit.csv")
    save_qubo(qubo_AES, "AES_256bit.csv")