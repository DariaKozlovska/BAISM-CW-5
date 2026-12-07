import base64
import os
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI()

state = {
    "public_key": None,
    "aes_key": None
}


class RegisterKeyIn(BaseModel):
    public_key: str


@app.post("/register-key")
def register_key(body: RegisterKeyIn):
    try:
        der = base64.b64decode(body.public_key, validate=True)

        public_key = serialization.load_der_public_key(der)

        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("Przesłany klucz nie jest kluczem RSA")

        state["public_key"] = public_key

        state["aes_key"] = None

    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Niepoprawny klucz: {e}"
        )

    return {"status": "ok"}


@app.get("/get-secret")
def get_secret():
    if state["public_key"] is None:
        raise HTTPException(
            status_code=400,
            detail="Najpierw zarejestruj klucz publiczny przez /register-key"
        )

    if state["aes_key"] is None:
        state["aes_key"] = AESGCM.generate_key(bit_length=256)

    encrypted = state["public_key"].encrypt(
        state["aes_key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return {
        "encrypted_secret": base64.b64encode(encrypted).decode("utf-8")
    }


@app.get("/get-message")
def get_message():
    if state["aes_key"] is None:
        raise HTTPException(
            status_code=400,
            detail="Brak klucza AES. Najpierw wykonaj /get-secret"
        )
    
    message = f"Pozdrowienia z serwera, czas: {int(time.time())}".encode("utf-8")

    iv = os.urandom(12)

    ct_and_tag = AESGCM(state["aes_key"]).encrypt(
        iv,
        message,
        None
    )

    encrypted_message = iv + ct_and_tag

    return {
        "ciphertext": base64.b64encode(encrypted_message).decode("utf-8")
    }