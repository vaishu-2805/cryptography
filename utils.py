from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os
import pickle
from cryptography.exceptions import InvalidSignature

def generate_ecdsa_keypair():
    private_key = ec.generate_private_key(ec.SECP384R1())
    return private_key, private_key.public_key()

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()

def hash_data(data):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()

def sign_data(private_key, data):
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

def verify_signature(public_key, signature, data):
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

def encrypt_aes_gcm(data, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()
    return ct, encryptor.tag

def decrypt_aes_gcm(ct, key, iv, tag):
    try:
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ct) + decryptor.finalize()
    except Exception as e:
        raise Exception(f"Decryption failed: {e}")

def derive_shared_key(private_key, peer_public_key):
    shared = private_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(hashes.SHA256(), length=32, salt=None, info=b'session_key').derive(shared)

def serialize_key(key):
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def deserialize_key(pem_bytes):
    return serialization.load_pem_public_key(pem_bytes)