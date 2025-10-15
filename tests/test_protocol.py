"""
Comprehensive test suite for H&R Secure Contract Exchange Protocol.
Tests all cryptographic operations and protocol sequences.
"""

import unittest
import os
import json
import datetime
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Add parent directory to path to import protocol
import sys
sys.path.append(str(Path(__file__).parent.parent))
from h_r_protocol_secure import Party, derive_session_key, aes_encrypt, aes_decrypt, sha256

class TestCryptographicPrimitives(unittest.TestCase):
    """Test individual cryptographic operations"""
    
    def setUp(self):
        self.seller = Party('SellerSolicitor')
        self.hr = Party('H&R')
        self.buyer = Party('MrsHarvey')
        self.test_data = b"Test contract data"

    def test_key_generation(self):
        """Verify key pair generation"""
        for party in [self.seller, self.hr, self.buyer]:
            keys = party.serialize_keys()
            self.assertIn('x25519_public', keys)
            self.assertIn('ed25519_public', keys)
            self.assertEqual(len(bytes.fromhex(keys['x25519_public'])), 32)
            self.assertEqual(len(bytes.fromhex(keys['ed25519_public'])), 32)

    def test_key_exchange(self):
        """Test ECDH key exchange"""
        key_s_h = derive_session_key(self.seller.x25519_private, self.hr.x25519_public)
        key_h_s = derive_session_key(self.hr.x25519_private, self.seller.x25519_public)
        self.assertEqual(key_s_h, key_h_s)
        self.assertEqual(len(key_s_h), 32)

    def test_encryption(self):
        """Test AES-GCM encryption/decryption"""
        session_key = derive_session_key(self.seller.x25519_private, self.hr.x25519_public)
        encrypted = aes_encrypt(session_key, self.test_data)
        decrypted = aes_decrypt(session_key, encrypted)
        self.assertEqual(self.test_data, decrypted)

    def test_signature(self):
        """Test Ed25519 signatures"""
        data_hash = sha256(self.test_data)
        signature = self.buyer.ed25519_private.sign(data_hash)
        # Should not raise an exception
        self.buyer.ed25519_public.verify(signature, data_hash)

class TestProtocolSequence(unittest.TestCase):
    """Test the complete protocol sequence"""

    def setUp(self):
        self.seller = Party('SellerSolicitor')
        self.hr = Party('H&R')
        self.buyer = Party('MrsHarvey')
        self.contract = b"Property Sale Contract: 123 Main St, London. Price: 500,000 GBP."
        self.output_dir = Path('test_output')
        self.output_dir.mkdir(exist_ok=True)

    def test_full_exchange(self):
        """Test complete contract exchange sequence"""
        # 1. Seller -> H&R
        session_key_s_h = derive_session_key(self.seller.x25519_private, self.hr.x25519_public)
        enc_contract_s_h = aes_encrypt(session_key_s_h, self.contract)
        
        # 2. H&R -> Buyer
        session_key_h_b = derive_session_key(self.hr.x25519_private, self.buyer.x25519_public)
        enc_contract_h_b = aes_encrypt(session_key_h_b, self.contract)
        
        # 3. Buyer signs
        contract_buyer = aes_decrypt(session_key_h_b, enc_contract_h_b)
        self.assertEqual(contract_buyer, self.contract)  # Verify decryption
        
        contract_hash = sha256(contract_buyer)
        signature = self.buyer.ed25519_private.sign(contract_hash)
        
        # 4. H&R verifies
        try:
            self.buyer.ed25519_public.verify(signature, contract_hash)
            verified_by_hr = True
        except Exception:
            verified_by_hr = False
        self.assertTrue(verified_by_hr)
        
        # 5. Forward to Seller
        signed_package = {
            'contract_hash': contract_hash.hex(),
            'signature': signature.hex(),
            'buyer_public_key': self.buyer.serialize_keys()['ed25519_public']
        }
        enc_signed_seller = aes_encrypt(session_key_s_h, json.dumps(signed_package).encode())
        
        # 6. Seller verifies
        signed_package_dec = json.loads(aes_decrypt(session_key_s_h, enc_signed_seller))
        contract_hash2 = bytes.fromhex(signed_package_dec['contract_hash'])
        signature2 = bytes.fromhex(signed_package_dec['signature'])
        buyer_pub = ed25519.Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(signed_package_dec['buyer_public_key'])
        )
        
        try:
            buyer_pub.verify(signature2, contract_hash2)
            verified_by_seller = True
        except Exception:
            verified_by_seller = False
        self.assertTrue(verified_by_seller)

class TestKeyReuse(unittest.TestCase):
    """Test protocol behavior with stored keys"""
    
    def setUp(self):
        self.key_store = {}
        
    def test_key_reuse(self):
        """Test communication with stored keys"""
        # First communication
        seller = Party('SellerSolicitor')
        hr = Party('H&R')
        
        # Store public keys
        self.key_store['seller'] = seller.serialize_keys()
        self.key_store['hr'] = hr.serialize_keys()
        
        # Simulate later communication
        seller2 = Party('SellerSolicitor')
        hr2 = Party('H&R')
        
        # Use stored public keys
        session_key1 = derive_session_key(
            seller.x25519_private,
            x25519.X25519PublicKey.from_public_bytes(
                bytes.fromhex(self.key_store['hr']['x25519_public'])
            )
        )
        
        session_key2 = derive_session_key(
            hr.x25519_private,
            x25519.X25519PublicKey.from_public_bytes(
                bytes.fromhex(self.key_store['seller']['x25519_public'])
            )
        )
        
        self.assertEqual(session_key1, session_key2)

if __name__ == '__main__':
    unittest.main()
