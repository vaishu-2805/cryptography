import unittest
import sys
import os
import json
from pathlib import Path

# Add parent directory to path to import h_r_protocol_secure
sys.path.append(str(Path(__file__).parent.parent))
from h_r_protocol_secure import Party, derive_session_key, aes_encrypt, aes_decrypt, sha256

class TestHRProtocol(unittest.TestCase):
    def setUp(self):
        self.seller = Party('SellerSolicitor')
        self.hr = Party('H&R')
        self.buyer = Party('MrsHarvey')
        self.test_data = b"Test contract data"

    def test_key_generation(self):
        """Test that keys are properly generated for each party"""
        for party in [self.seller, self.hr, self.buyer]:
            keys = party.serialize_keys()
            self.assertIn('x25519_public', keys)
            self.assertIn('ed25519_public', keys)
            self.assertEqual(len(bytes.fromhex(keys['x25519_public'])), 32)
            self.assertEqual(len(bytes.fromhex(keys['ed25519_public'])), 32)

    def test_session_key_derivation(self):
        """Test that session keys can be derived between parties"""
        key_s_h = derive_session_key(self.seller.x25519_private, self.hr.x25519_public)
        key_h_s = derive_session_key(self.hr.x25519_private, self.seller.x25519_public)
        self.assertEqual(key_s_h, key_h_s)

    def test_encryption_decryption(self):
        """Test that encryption and decryption work correctly"""
        session_key = derive_session_key(self.seller.x25519_private, self.hr.x25519_public)
        encrypted = aes_encrypt(session_key, self.test_data)
        decrypted = aes_decrypt(session_key, encrypted)
        self.assertEqual(self.test_data, decrypted)

    def test_signature_verification(self):
        """Test that signatures can be created and verified"""
        data_hash = sha256(self.test_data)
        signature = self.buyer.ed25519_private.sign(data_hash)
        # This should not raise an exception
        self.buyer.ed25519_public.verify(signature, data_hash)

if __name__ == '__main__':
    unittest.main()

def test_signature():
    priv, pub = generate_ecdsa_keypair()
    data = b"Test"
    h = hash_data(data)
    sig = sign_data(priv, h)
    assert verify_signature(pub, sig, h)
    assert not verify_signature(pub, sig, hash_data(b"Tampered"))