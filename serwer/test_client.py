import base64
import requests
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

B = "http://127.0.0.1:8000"

priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_der = priv.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)

print("1) register:", requests.post(B + "/register-key",
      json={"public_key": base64.b64encode(pub_der).decode()}).json())

enc = base64.b64decode(requests.get(B + "/get-secret").json()["encrypted_secret"])
key = priv.decrypt(enc, padding.OAEP(
    mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None))
print("2) klucz AES, długość w bajtach:", len(key))

raw = base64.b64decode(requests.get(B + "/get-message").json()["ciphertext"])
iv, ct = raw[:12], raw[12:]
print("3) wiadomość:", AESGCM(key).decrypt(iv, ct, None).decode())