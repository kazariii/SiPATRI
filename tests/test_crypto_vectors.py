"""Cross-check the portable C++ primitives against RFC vectors and pyca/cryptography.

    python tests/test_crypto_vectors.py evidence/local/pqc-build/crypto-test.exe
"""
import hashlib
import random
import subprocess
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.poly1305 import Poly1305

LENGTHS = [0, 1, 15, 16, 17, 31, 32, 47, 63, 64, 65, 127, 128, 129, 160, 207, 1519]


def h(data):
    return data.hex() or "-"


def cases():
    rng = random.Random(1305)
    rand = lambda n: bytes(rng.getrandbits(8) for _ in range(n))
    # RFC 8439 section 2.5.2 and FIPS 180-2 "abc", fixed so a shared library bug cannot hide.
    yield ("poly " + bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").hex()
           + " " + b"Cryptographic Forum Research Group".hex(), "a8061dc1305136c6c22b8baf0c0127a9")
    yield "sha " + b"abc".hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    for n in LENGTHS + [rng.randrange(2000) for _ in range(20)]:
        data = rand(n)
        yield f"sha {h(data)}", hashlib.sha256(data).hexdigest()
        key, nonce, counter = rand(32), rand(12), rng.choice([0, 1, 7, 0xfffffff0])
        if n <= 64 * (0x100000000 - counter):
            stream = Cipher(algorithms.ChaCha20(key, counter.to_bytes(4, "little") + nonce), None).encryptor()
            yield f"chacha {key.hex()} {nonce.hex()} {counter} {h(data)}", stream.update(data).hex()
        mac = Poly1305(key)
        mac.update(data)
        yield f"poly {key.hex()} {h(data)}", mac.finalize().hex()
        aad = rand(rng.choice([0, 1, 15, 16, 47, 63, 64, 100]))
        yield (f"aead {key.hex()} {nonce.hex()} {h(aad)} {h(data)}",
               ChaCha20Poly1305(key).encrypt(nonce, data, aad).hex())
        secret, salt, info = rand(32), rand(32), rand(rng.choice([0, 3, 35, 80]))
        yield (f"hkdf {secret.hex()} {salt.hex()} {h(info)}",
               HKDF(hashes.SHA256(), 32, salt, info).derive(secret).hex())


def main():
    tool = sys.argv[1]
    batch = list(cases())
    result = subprocess.run([tool], input="\n".join(c for c, _ in batch) + "\n",
                            capture_output=True, text=True, check=True)
    lines = result.stdout.splitlines()
    assert len(lines) == len(batch), (len(lines), len(batch))
    failures = [(c[:60], want, got) for (c, want), got in zip(batch, lines) if want != got]
    for failure in failures:
        print("FAIL", *failure)
    print(f"crypto vectors: {len(batch) - len(failures)}/{len(batch)} passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
