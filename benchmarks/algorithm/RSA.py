from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

def rsa_encrypt(plaintext, block_size=190):
    key = RSA.generate(2048)
    public_key = key.publickey()
    cipher_rsa = PKCS1_OAEP.new(public_key)

    encrypted_blocks = [
        cipher_rsa.encrypt(plaintext[i:i + block_size].encode())
        for i in range(0, len(plaintext), block_size)
    ]
    encrypted_data = b"".join(encrypted_blocks)
    return encrypted_data, public_key.export_key(), key.export_key()

def rsa_decrypt(encrypted_data, private_key_data, block_size=256):
    private_key = RSA.import_key(private_key_data)
    cipher_rsa = PKCS1_OAEP.new(private_key)

    decrypted_blocks = [
        cipher_rsa.decrypt(encrypted_data[i:i + block_size]).decode()
        for i in range(0, len(encrypted_data), block_size)
    ]
    return ''.join(decrypted_blocks)
