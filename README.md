# Eirn: Signature-Free Post-Quantum Authenticated Key Exchange from Module Lattices

![C11](https://img.shields.io/badge/C-11-blue.svg)
![Cryptography](https://img.shields.io/badge/Cryptography-Post--Quantum-green.svg)
![Security](https://img.shields.io/badge/Security-eCK--Secure-orange.svg)

Eirn is a post-quantum cryptographic ecosystem constructed entirely over Module Lattices (MLWE). It eliminates reliance on classical Elliptic Curve Diffie-Hellman (ECDH) and supplementary digital signature schemes, providing a standalone, signature-free paradigm for asynchronous End-to-End Encrypted (E2EE) messaging.

For the full cryptographic specification, sequence-of-games security proofs in the Random Oracle Model, and algorithmic design details, refer to the accompanying whitepaper included in this repository.

---

## Overview

Standard lattice-based primitives are unidirectional Key Encapsulation Mechanisms (KEMs), which cannot natively authenticate senders or support asynchronous interactive protocols. Eirn resolves this across four formally specified layers:

**Eirn-KEM** — The foundational IND-CCA2 secure KEM, constructed from an IND-CPA public-key encryption scheme via the FO⊥ implicit rejection transform. Polynomial arithmetic is accelerated using O(n log n) Negacyclic NTT operations over the ring Z_q[X]/(X^256 + 1).

**NAXOS-KEM** — A novel adaptation of the LLM-NAXOS random oracle technique to the MLWE setting. By binding encapsulation randomness to the sender's long-term secret key, NAXOS-KEM enforces implicit sender authentication and achieves extended Canetti-Krawczyk (eCK) security without requiring digital signatures. A formal sequence-of-games proof in the ROM is provided in the whitepaper.

**Eirn-AKE** — An asynchronous Authenticated Key Exchange protocol replacing the X3DH handshake. Alice constructs an initial MSG0 frame by performing four encapsulations across Bob's prekey bundle, with authentication derived entirely through NAXOS-KEM. No Dilithium, Falcon, or EdDSA signatures are involved.

**Eirn-Ratchet** — A continuous asymmetric KEM-ratchet providing per-message forward secrecy and post-compromise security (PCS), mirroring the security guarantees of the Double Ratchet Algorithm without Diffie-Hellman operations.

---

## Security Properties

| Property | Status |
|---|---|
| IND-CCA2 (Eirn-KEM) | Proven via FO transform under MLWE |
| eCK-security (NAXOS-KEM) | Sequence-of-games proof in ROM |
| Forward Secrecy | Per-message via KEM-ratchet |
| Post-Compromise Security | Achieved after clean round-trip |
| Constant-Time Implementation | No data-dependent branches |

Eirn-AKE operates under a Trust-On-First-Use (TOFU) or Out-Of-Band (OOB) identity verification assumption. A malicious directory server can execute a Man-in-the-Middle attack if long-term identity keys are not verified externally. When identity keys are verified out-of-band (e.g., via Safety Number comparison or QR code), the server is cryptographically locked out of forging sessions, as all encapsulations strictly require possession of the corresponding long-term secrets.

The eCK security proof is currently restricted to the classical Random Oracle Model. Extension to the Quantum Random Oracle Model (QROM) remains an open problem.

---

## Parameters and Performance

All benchmarks were collected on a single core of an Apple M-series processor using `gcc -O3`, averaged over 1000 iterations.

| Primitive | Size / Latency |
|---|---|
| Identity Public Key (PK) | 800 bytes |
| Ciphertext (CT) | 1152 bytes |
| Secret Key (SK) | 1632 bytes |
| MSG0 Handshake Frame | ~6209 bytes |
| NTT (single polynomial) | ~0.003 ms |
| KeyGen | ~0.298 ms |
| Encapsulation | ~0.177 ms |
| Decapsulation | ~0.050 ms |
| AKE Handshake Send | ~0.901 ms |
| KEM-Ratchet Advance | ~0.487 ms |

Public keys are serialized using 12-bit coefficient packing (q = 3329 < 2^12), packing two coefficients into three bytes. This achieves 800-byte identity keys at NIST Security Level 1, matching CRYSTALS-Kyber-512 compactness.

Concrete bit-security estimates via the Core-SVP methodology:

| Parameter Set | k | NIST Level | Classical | Quantum |
|---|---|---|---|---|
| Eirn-512 | 2 | Level 1 | 118 bits | 107 bits |
| Eirn-768 | 3 | Level 3 | 175 bits | 159 bits |
| Eirn-1024 | 4 | Level 5 | 241 bits | 220 bits |

---

## Repository Structure

```
eirn/
├── Makefile
├── header/
│   ├── kem.h
│   ├── ntt.h
│   ├── poly.h
│   └── eirn_ake.h
└── src/
    ├── kem.c
    ├── ntt.c
    ├── poly.c
    ├── eirn_ake.c
    └── main.c
```

---

## Build Instructions

Requirements: `gcc`, `make`

```bash
git clone https://github.com/blckdfly/eirn.git
cd eirn
make clean && make
./eirn
```

A successful build will execute full KEM, AKE, and ratchet roundtrip tests and print per-operation benchmark results.

---

## References

- Marlinspike, Perrin. *The X3DH Key Agreement Protocol.* Signal Foundation, 2016.
- Perrin, Marlinspike. *The Double Ratchet Algorithm.* Signal Foundation, 2016.
- Kret, Schmidt. *The PQXDH Key Agreement Protocol.* Signal Foundation, 2023.
- LaMacchia, Lauter, Mityagin. *Stronger Security of Authenticated Key Exchange.* ProvSec 2007.
- Langlois, Stehlé. *Worst-Case to Average-Case Reductions for Module Lattices.* Designs, Codes and Cryptography, 2015.
- Hofheinz, Hövelmanns, Kiltz. *A Modular Analysis of the Fujisaki–Okamoto Transformation.* TCC 2017.
- Bos et al. *CRYSTALS-Kyber: A CCA-Secure Module-Lattice-Based KEM.* IEEE EuroS&P 2018.

---

*Aleshnatt — 2026*