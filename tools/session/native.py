"""ctypes access to the native PQC library; tools/wokwi/bundle.py uses it to create FN-DSA identities."""
import ctypes as C
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Built by tools/pqc_build.py.
LIBRARY = ROOT / "evidence/local/pqc-build" / ("pqc-session.dll" if os.name == "nt" else "libpqc-session.so")


class Native:
    def __init__(self):
        self.lib = C.CDLL(str(LIBRARY))
        self.lib.ps_keypair.argtypes = [C.c_void_p, C.c_void_p]

    def keypair(self):
        secret, public = C.create_string_buffer(1345), C.create_string_buffer(897)
        if self.lib.ps_keypair(secret, public) != 1:
            raise RuntimeError("FN-DSA key generation failed")
        return secret.raw, public.raw
