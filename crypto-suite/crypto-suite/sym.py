import json, os, struct, hashlib, hmac
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from errors import IntegrityError, BadPasswordError, InvalidFormatError, KeyPolicyError
from logger import log_event

MAGIC = b"CSUITE1\n"
STORE = Path("keystore.json")

def _derive(password: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(password.encode())

def create_key(password: str, bits=256, max_uses=1000):
    if bits not in (128, 192, 256): raise ValueError("bits must be 128, 192 or 256")
    key = os.urandom(bits // 8)
    salt, nonce = os.urandom(16), os.urandom(12)
    wrap = _derive(password, salt)
    encrypted = AESGCM(wrap).encrypt(nonce, key, None)
    key_id = os.urandom(6).hex()
    data = json.loads(STORE.read_text()) if STORE.exists() else {}
    data[key_id] = {"bits": bits, "salt": salt.hex(), "nonce": nonce.hex(),
                    "wrapped": encrypted.hex(), "uses": 0, "max_uses": max_uses,
                    "status": "active"}
    STORE.write_text(json.dumps(data, indent=2))
    log_event("key-create", key_id=key_id, bits=bits)
    return key_id

def _load_key(key_id, password, for_encrypt=False):
    try:
        data = json.loads(STORE.read_text())
        item = data[key_id]
        if for_encrypt and item["status"] != "active": raise KeyPolicyError("Key is not active")
        if for_encrypt and item["uses"] >= item["max_uses"]: raise KeyPolicyError("Key use limit reached")
        key = AESGCM(_derive(password, bytes.fromhex(item["salt"]))).decrypt(
            bytes.fromhex(item["nonce"]), bytes.fromhex(item["wrapped"]), None)
        return key, item, data
    except KeyError as e:
        raise InvalidFormatError("Unknown key id or invalid keystore") from e
    except KeyPolicyError:
        raise
    except Exception as e:
        raise BadPasswordError("Incorrect password or damaged keystore") from e

def encrypt(data: bytes, key_id: str, password: str, mode="GCM") -> bytes:
    key, item, store = _load_key(key_id, password, True)
    header = {"mode": mode.upper(), "key_bits": item["bits"], "key_id": key_id}
    if mode.upper() == "GCM":
        nonce = os.urandom(12); header["nonce"] = nonce.hex()
        head = json.dumps(header, sort_keys=True).encode()
        ciphertext = AESGCM(key).encrypt(nonce, data, head)
        payload = MAGIC + struct.pack(">I", len(head)) + head + ciphertext
    elif mode.upper() == "CBC-HMAC":
        iv = os.urandom(16); header["iv"] = iv.hex()
        head = json.dumps(header, sort_keys=True).encode()
        padder = padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        mac_key = hashlib.sha256(key + b"mac").digest()
        tag = hmac.new(mac_key, head + ciphertext, hashlib.sha256).digest()
        payload = MAGIC + struct.pack(">I", len(head)) + head + ciphertext + tag
    else:
        raise ValueError("mode must be GCM or CBC-HMAC")
    item["uses"] += 1
    STORE.write_text(json.dumps(store, indent=2))
    log_event("symmetric-encrypt", mode=mode, bytes=len(data))
    return payload

def decrypt(container: bytes, password: str) -> bytes:
    try:
        if not container.startswith(MAGIC): raise InvalidFormatError("Bad container signature")
        n = struct.unpack(">I", container[8:12])[0]
        head = container[12:12+n]
        header = json.loads(head)
        key, _, _ = _load_key(header["key_id"], password)
        body = container[12+n:]
        if header["mode"] == "GCM":
            return AESGCM(key).decrypt(bytes.fromhex(header["nonce"]), body, head)
        if header["mode"] == "CBC-HMAC":
            if len(body) < 32: raise IntegrityError("Missing HMAC")
            ciphertext, tag = body[:-32], body[-32:]
            mac_key = hashlib.sha256(key + b"mac").digest()
            expected = hmac.new(mac_key, head + ciphertext, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected): raise IntegrityError("HMAC mismatch")
            dec = Cipher(algorithms.AES(key), modes.CBC(bytes.fromhex(header["iv"]))).decryptor()
            padded = dec.update(ciphertext) + dec.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            return unpadder.update(padded) + unpadder.finalize()
        raise InvalidFormatError("Unknown encryption mode")
    except (IntegrityError, BadPasswordError, InvalidFormatError):
        raise
    except Exception as e:
        raise IntegrityError("Data is damaged or authentication failed") from e

def rotate_key(old_key_id, password, bits=256):
    key_id = create_key(password, bits)
    data = json.loads(STORE.read_text())
    if old_key_id in data: data[old_key_id]["status"] = "retired"
    STORE.write_text(json.dumps(data, indent=2))
    return key_id
