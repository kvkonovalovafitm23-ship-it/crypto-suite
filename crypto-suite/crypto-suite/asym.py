from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from errors import BadPasswordError, IntegrityError

def generate_rsa(name="alice", bits=2048, password="change-me"):
    if bits not in (2048, 3072, 4096): raise ValueError("RSA bits must be 2048, 3072 or 4096")
    Path("keys").mkdir(exist_ok=True)
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()))
    pub = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    Path(f"keys/{name}_priv.pem").write_bytes(priv)
    Path(f"keys/{name}_pub.pem").write_bytes(pub)
    return f"keys/{name}_priv.pem", f"keys/{name}_pub.pem"

def load_private(path, password):
    try: return serialization.load_pem_private_key(Path(path).read_bytes(), password=password.encode())
    except Exception as e: raise BadPasswordError("Invalid private-key password or PEM file") from e

def load_public(path):
    try: return serialization.load_pem_public_key(Path(path).read_bytes())
    except Exception as e: raise ValueError("Invalid public PEM") from e

def rsa_encrypt(public_path, data):
    return load_public(public_path).encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def rsa_decrypt(private_path, data, password):
    return load_private(private_path, password).decrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def sign(private_path, data, password, algorithm="RSA"):
    key = load_private(private_path, password)
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return key.sign(data, ec.ECDSA(hashes.SHA256()))

def verify(public_path, data, signature):
    key = load_public(public_path)
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        else: key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature: return False

def generate_ecdsa(name="alice_ec", curve="P-256", password="change-me"):
    Path("keys").mkdir(exist_ok=True)
    c = ec.SECP256R1() if curve == "P-256" else ec.SECP384R1()
    private = ec.generate_private_key(c)
    Path(f"keys/{name}_priv.pem").write_bytes(private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password.encode())))
    Path(f"keys/{name}_pub.pem").write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return f"keys/{name}_priv.pem", f"keys/{name}_pub.pem"
