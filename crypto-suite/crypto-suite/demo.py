from pathlib import Path
from sym import create_key, encrypt, decrypt
from asym import generate_rsa, rsa_encrypt, rsa_decrypt, sign, verify
from hybrid import encrypt as henc, decrypt as hdec

def main():
    password = "Demo-Password-2026!"
    message = b"Crypto-suite demonstration"
    kid = create_key(password)
    for mode in ("GCM", "CBC-HMAC"):
        blob = encrypt(message, kid, password, mode)
        assert decrypt(blob, password) == message
        print(f"{mode}: {len(blob)} bytes; round-trip OK")
    priv, pub = generate_rsa("demo", 2048, password)
    cipher = rsa_encrypt(pub, b"Short RSA message")
    assert rsa_decrypt(priv, cipher, password) == b"Short RSA message"
    sig = sign(priv, message, password)
    print("RSA signature valid:", verify(pub, message, sig))
    package = henc(pub, b"Hybrid message")
    assert hdec(priv, password, package) == b"Hybrid message"
    print("Hybrid encryption: OK")
if __name__ == "__main__": main()
