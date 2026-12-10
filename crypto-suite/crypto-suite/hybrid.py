import json, os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from asym import load_public, load_private
from errors import IntegrityError

MAGIC = b"CSHYB1"

def encrypt(public_path, data):
    pub = load_public(public_path)
    key, nonce = os.urandom(32), os.urandom(12)
    wrapped = pub.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    header = json.dumps({"wrapped_key": wrapped.hex(), "nonce": nonce.hex(),
                         "rsa_bits": pub.key_size}, sort_keys=True).encode()
    return MAGIC + struct.pack(">I", len(header)) + header + AESGCM(key).encrypt(nonce, data, header)

def decrypt(private_path, password, package):
    try:
        if not package.startswith(MAGIC): raise ValueError("Bad hybrid signature")
        n = struct.unpack(">I", package[6:10])[0]
        head = package[10:10+n]
        h = json.loads(head)
        private = load_private(private_path, password)
        key = private.decrypt(bytes.fromhex(h["wrapped_key"]),
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        return AESGCM(key).decrypt(bytes.fromhex(h["nonce"]), package[10+n:], head)
    except Exception as e:
        raise IntegrityError("Hybrid package damaged or wrong private key/password") from e
