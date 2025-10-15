# Secure Digital Contract Exchange Protocol for Hackit & Run LLP

## Overview

This implementation provides a secure document handling, exchange, and signing protocol for property transactions, specifically designed for Hackit & Run LLP (H&R). The protocol facilitates secure communication between three parties:

1. H&R (buyer's solicitor)
2. Seller's solicitor (representing Mr. L.M. Facey)
3. Mrs. Harvey (the buyer)

## Protocol Design

### Cryptographic Primitives Used

1. **Key Exchange**: X25519 (Curve25519)

   - Chosen for its security, performance, and resistance to timing attacks
   - Used for establishing session keys between parties
   - Perfect forward secrecy through ephemeral key pairs

2. **Symmetric Encryption**: AES-256-GCM

   - Authenticated encryption providing both confidentiality and integrity
   - GCM mode ensures authenticity of ciphertext
   - 256-bit key length for long-term security

3. **Digital Signatures**: Ed25519

   - Fast, secure signature algorithm
   - Built on Edwards curve for enhanced security
   - Resistant to side-channel attacks
   - Legally binding under UK electronic signature laws

4. **Hash Function**: SHA-256

   - Used for document fingerprinting
   - Part of non-repudiation mechanism
   - Proven cryptographic security

5. **Key Derivation**: HKDF-SHA256
   - Derives secure session keys from shared secrets
   - Based on HMAC for robust extraction

### Protocol Workflow

```mermaid
sequenceDiagram
    participant SS as Seller's Solicitor
    participant HR as H&R
    participant B as Mrs. Harvey (Buyer)

    Note over SS,B: Initial Setup
    SS->>HR: Public Keys (X25519 + Ed25519)
    HR->>SS: Public Keys (X25519 + Ed25519)
    HR->>B: Public Keys (X25519 + Ed25519)
    B->>HR: Public Keys (X25519 + Ed25519)

    Note over SS,B: Contract Exchange
    SS->>HR: AES(Contract, SessionKey_S_H)
    HR->>B: AES(Contract, SessionKey_H_B)

    Note over B: Sign Contract
    B->>HR: Sign(Hash(Contract))

    Note over HR: Verify Signature
    HR->>SS: AES(SignedContract, SessionKey_S_H)
```

### Session Key Management

#### Case A: First-time Communication

1. Full key exchange required
2. Generate new ephemeral key pairs
3. Establish session keys through ECDH

#### Case B: Previous Communication

1. Reuse stored public keys
2. Optional: Generate new ephemeral keys for perfect forward secrecy
3. Quick session establishment

## Implementation Details

The protocol is implemented in Python using the `cryptography` library. Key components:

### Main Classes and Functions

1. `Party` class: Represents each participant

   - Manages key pairs (X25519 and Ed25519)
   - Handles encryption/decryption
   - Manages signatures

2. Key Management Functions:

   ```python
   def derive_session_key(priv: x25519.X25519PrivateKey,
                         peer_pub: x25519.X25519PublicKey) -> bytes:
       shared = priv.exchange(peer_pub)
       return HKDF(...).derive(shared)
   ```

3. Encryption Functions:
   ```python
   def aes_encrypt(key: bytes, plaintext: bytes) -> dict:
       aesgcm = AESGCM(key)
       nonce = os.urandom(12)
       ct = aesgcm.encrypt(nonce, plaintext, None)
       return {'nonce': nonce.hex(), 'ciphertext': ct.hex()}
   ```

## Security Analysis

### Strengths

1. **Perfect Forward Secrecy**

   - Session keys derived from ephemeral ECDH
   - Past communications remain secure if keys compromised

2. **Non-repudiation**

   - Ed25519 signatures provide legal proof
   - All actions logged with timestamps

3. **Integrity Protection**

   - AES-GCM provides authenticated encryption
   - Tampering detection built-in

4. **Key Separation**
   - Different keys for different purposes
   - Minimizes impact of key compromise

### Limitations

1. **Initial Trust Establishment**

   - First-time key exchange requires trusted channel/PKI
   - No built-in certificate authority

2. **Key Storage**

   - Secure storage of long-term keys needed
   - Implementation depends on OS security

3. **Timestamp Authority**
   - No external timestamp authority
   - Relies on local time

## Legal Compliance

This implementation complies with:

- UK Electronic Communications Act 2000
- eIDAS Regulation (EU) No 910/2014
- GDPR requirements for data protection

## Usage

```bash
# Install dependencies
pip install cryptography

# Run the protocol
python h_r_protocol_secure.py
```

## Output Files

The protocol generates several JSON files for audit:

- `public_keys.json`: Public keys of all parties
- `msg_seller_to_h.json`: Encrypted contract transmission
- `buyer_signed.json`: Signed contract details
- `h_audit_log.json`: Verification logs
- `final_audit.json`: Complete transaction record

## Conclusion

This protocol provides a secure, legally compliant solution for remote property transactions. It balances security requirements with usability and maintains a complete audit trail for legal verification.
