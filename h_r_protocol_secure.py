from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import json
import hashlib
import datetime
from pathlib import Path

from utils import hash_data  # Reuse existing hash function

def now():
    return datetime.datetime.utcnow().isoformat() + 'Z'

def sha256(data: bytes) -> bytes:
    return hash_data(data)  # Using existing hash function from utils.py

def save_json(obj, fname):
    os.makedirs('h_r_protocol_demo_out', exist_ok=True)
    with open(os.path.join('h_r_protocol_demo_out', fname), 'w') as f:
        json.dump(obj, f, indent=2)

class Party:
    def __init__(self, name):
        self.name = name
        self.x25519_private = x25519.X25519PrivateKey.generate()
        self.x25519_public = self.x25519_private.public_key()
        self.ed25519_private = ed25519.Ed25519PrivateKey.generate()
        self.ed25519_public = self.ed25519_private.public_key()

    def serialize_keys(self):
        return {
            'x25519_public': self.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            ).hex(),
            'ed25519_public': self.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            ).hex()
        }

def derive_session_key(priv: x25519.X25519PrivateKey, peer_pub: x25519.X25519PublicKey):
    shared = priv.exchange(peer_pub)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'H&R session key',
    )
    return hkdf.derive(shared)

def aes_encrypt(key: bytes, plaintext: bytes) -> dict:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return {'nonce': nonce.hex(), 'ciphertext': ct.hex()}

def aes_decrypt(key: bytes, enc: dict) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(bytes.fromhex(enc['nonce']), bytes.fromhex(enc['ciphertext']), None)

def main():
    print("Starting H&R Secure Digital Contract Exchange Protocol...")
    
    # 1. Generate keys
    seller = Party('SellerSolicitor')
    hr = Party('H&R')
    buyer = Party('MrsHarvey')

    print("1. Generated keys for all parties")
    
    # Save public keys
    save_json(
        {'seller': seller.serialize_keys(), 'hr': hr.serialize_keys(), 'buyer': buyer.serialize_keys()},
        'public_keys.json'
    )

    # 2. Seller → H&R: Encrypt contract
    contract = b"Property Sale Contract: 123 Main St, London. Price: 500,000 GBP."
    session_key_s_h = derive_session_key(seller.x25519_private, hr.x25519_public)
    enc_contract_s_h = aes_encrypt(session_key_s_h, contract)
    msg_seller_to_h = {
        'from': 'SellerSolicitor',
        'to': 'H&R',
        'timestamp': now(),
        'enc_contract': enc_contract_s_h,
        'seller_x25519_pub': seller.serialize_keys()['x25519_public'],
    }
    save_json(msg_seller_to_h, 'msg_seller_to_h.json')
    print("2. Seller encrypted and sent contract to H&R")

    # 3. H&R → Buyer: Re-encrypt contract
    session_key_h_b = derive_session_key(hr.x25519_private, buyer.x25519_public)
    enc_contract_h_b = aes_encrypt(session_key_h_b, contract)
    msg_h_to_b = {
        'from': 'H&R',
        'to': 'MrsHarvey',
        'timestamp': now(),
        'enc_contract': enc_contract_h_b,
        'hr_x25519_pub': hr.serialize_keys()['x25519_public'],
    }
    save_json(msg_h_to_b, 'msg_h_to_b.json')
    print("3. H&R forwarded encrypted contract to Buyer")

    # 4. Buyer decrypts, signs hash, returns
    contract_buyer = aes_decrypt(session_key_h_b, enc_contract_h_b)
    contract_hash = sha256(contract_buyer)
    signature = buyer.ed25519_private.sign(contract_hash)
    buyer_signed = {
        'from': 'MrsHarvey',
        'to': 'H&R',
        'timestamp': now(),
        'contract_hash': contract_hash.hex(),
        'signature': signature.hex(),
        'buyer_ed25519_pub': buyer.serialize_keys()['ed25519_public'],
    }
    save_json(buyer_signed, 'buyer_signed.json')
    print("4. Buyer signed the contract")

    # 5. H&R verifies signature, logs, forwards to Seller
    try:
        buyer.ed25519_public.verify(signature, contract_hash)
        verified = True
        print("5. H&R verified buyer's signature: Valid")
    except Exception:
        verified = False
        print("5. H&R verified buyer's signature: Invalid!")
    
    h_audit_log = {
        'event': 'Verify Buyer Signature',
        'timestamp': now(),
        'verified': verified,
        'contract_hash': contract_hash.hex(),
        'signature': signature.hex(),
        'buyer_ed25519_pub': buyer.serialize_keys()['ed25519_public'],
    }
    save_json(h_audit_log, 'h_audit_log.json')

    # Forward signed contract to Seller
    signed_package = json.dumps(buyer_signed).encode()
    enc_signed_seller = aes_encrypt(session_key_s_h, signed_package)
    final_audit = {
        'from': 'H&R',
        'to': 'SellerSolicitor',
        'timestamp': now(),
        'enc_signed_contract': enc_signed_seller,
        'hr_x25519_pub': hr.serialize_keys()['x25519_public'],
    }
    save_json(final_audit, 'final_audit.json')
    print("6. H&R forwarded signed contract to Seller")

    # 6. Seller decrypts, verifies signature
    signed_package_dec = aes_decrypt(session_key_s_h, enc_signed_seller)
    signed_data = json.loads(signed_package_dec)
    contract_hash2 = bytes.fromhex(signed_data['contract_hash'])
    signature2 = bytes.fromhex(signed_data['signature'])
    buyer_pub_bytes = bytes.fromhex(signed_data['buyer_ed25519_pub'])
    buyer_pub = ed25519.Ed25519PublicKey.from_public_bytes(buyer_pub_bytes)
    try:
        buyer_pub.verify(signature2, contract_hash2)
        print("7. Seller verified buyer's signature: Valid")
    except Exception:
        print("7. Seller verified buyer's signature: Invalid!")

if __name__ == "__main__":
    main()
