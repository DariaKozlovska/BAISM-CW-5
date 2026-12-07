import base64
import os
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI()

# Stan w pamięci RAM (wystarczy na PoC)
state = {"public_key": None, "aes_key": None}


class RegisterKeyIn(BaseModel):
    public_key: str


@app.post("/register-key")
def register_key(body: RegisterKeyIn):
    try:
        der = base64.b64decode(body.public_key)
        state["public_key"] = serialization.load_der_public_key(der)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Niepoprawny klucz: {e}")
    return {"status": "ok"}


@app.get("/get-secret")
def get_secret():
    if state["public_key"] is None:
        raise HTTPException(status_code=400, detail="Najpierw /register-key")
    if state["aes_key"] is None:
        state["aes_key"] = AESGCM.generate_key(bit_length=256)  # 256 bitów

    # Uwaga: MGF1 z SHA-1 to domyślne zachowanie Javy/Androida dla
    # "OAEPWithSHA-256AndMGF1Padding". Jeśli deszyfrowanie na telefonie
    # się nie uda, to pierwsze miejsce do sprawdzenia.
    encrypted = state["public_key"].encrypt(
        state["aes_key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {"encrypted_secret": base64.b64encode(encrypted).decode()}


@app.get("/get-message")
def get_message():
    if state["aes_key"] is None:
        raise HTTPException(status_code=400, detail="Brak klucza AES, najpierw /get-secret")

    message = f"Pozdrowienia z serwera, czas: {int(time.time())}".encode("utf-8")
    iv = os.urandom(12)  # 96-bitowy IV, zalecany dla GCM
    ct_and_tag = AESGCM(state["aes_key"]).encrypt(iv, message, None)  # ciphertext || tag
    return {"ciphertext": base64.b64encode(iv + ct_and_tag).decode()}  # iv || ciphertext || tag