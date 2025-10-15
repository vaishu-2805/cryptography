# Protocol Sequence Diagrams

## Initial Key Exchange (First-Time Communication)

```mermaid
sequenceDiagram
    participant SS as Seller's Solicitor
    participant HR as H&R
    participant B as Mrs. Harvey (Buyer)

    SS->>HR: Generate X25519 & Ed25519 keypairs
    HR->>SS: Exchange public keys
    Note over SS,HR: Establish session key via ECDH

    HR->>B: Generate & exchange keys
    B->>HR: Public keys
    Note over HR,B: Establish session key via ECDH
```

## Contract Exchange Process

```mermaid
sequenceDiagram
    participant SS as Seller's Solicitor
    participant HR as H&R
    participant B as Mrs. Harvey (Buyer)

    SS->>+HR: AES-GCM(Contract)
    HR->>-SS: Acknowledge receipt

    HR->>+B: AES-GCM(Contract)
    B->>B: Review contract
    B->>B: Generate SHA-256 hash
    B->>B: Sign with Ed25519
    B->>-HR: AES-GCM(Signature)

    HR->>HR: Verify signature
    HR->>+SS: AES-GCM(Signed Contract)
    SS->>SS: Verify signature
    SS->>-HR: Confirmation
```

## Key Reuse (Subsequent Communications)

```mermaid
sequenceDiagram
    participant SS as Seller's Solicitor
    participant HR as H&R

    Note over SS,HR: Load stored public keys
    SS->>HR: Optional: New ephemeral keys
    HR->>SS: Optional: New ephemeral keys
    Note over SS,HR: Quick session establishment
```

# Security Analysis

## Cryptographic Primitives

1. X25519 (Curve25519)

   - 128-bit security level
   - Designed for ECDH
   - Resistant to timing attacks
   - Safe against invalid-curve attacks

2. Ed25519

   - Based on Edwards curve
   - Schnorr signature scheme
   - Batch verification support
   - Fast, secure signing

3. AES-256-GCM
   - 256-bit key strength
   - Authenticated encryption
   - No padding oracle attacks
   - NIST approved

## Legal Framework

Under UK law:

- Electronic Communications Act 2000
- Electronic Signatures Regulations 2002
- eIDAS compliance
- GDPR considerations
