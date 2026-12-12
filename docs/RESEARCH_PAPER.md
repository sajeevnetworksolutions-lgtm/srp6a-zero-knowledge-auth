# Password-Authenticated Key Exchange via SRP-6a over 2048-Bit Safe Prime Groups: Empirical Implementation and Security Audit

**Domain:** Applied Cryptography, Augmented PAKE (SRP-6a), & Web Authentication Security  
**Standards Referenced:** IETF RFC 2945, IETF RFC 5054, NIST FIPS 180-4 (SHA-256), RFC 5869 (HKDF)  

---

## I. Introduction

Password-based authentication remains the dominant user-facing identity mechanism across web and enterprise applications. Conventional server-side password schemes transmit the plaintext password over a TLS channel and verify it against a salted password hash (`bcrypt`, `PBKDF2`, or `scrypt`) stored in a backend database. While TLS protects data in transit against passive network eavesdroppers, conventional architectures exhibit two structural weaknesses: (1) any TLS termination proxy, logging middleware, or phishing site receives the user's plaintext password, and (2) a compromised server database exposes password-equivalent hashes that attackers can test offline using high-throughput GPU cracking clusters.

To mitigate wire exposure and eliminate direct password-equivalent storage, this work implements and audits an application-layer **Secure Remote Password (SRP-6a)** authentication system using the standardized **RFC 5054 2048-bit safe prime group** ($N = 2q + 1, g = 2$) with **SHA-256**, **HKDF-SHA256**, and **AES-GCM-256**.

**Clarification on Zero-Knowledge Terminology:** Although SRP-6a is colloquially described as a "zero-knowledge password proof," in formal cryptography it is classified as an **Augmented Password-Authenticated Key Exchange (aPAKE)** protocol. Over the network wire, neither the password $P$ nor the secret exponent $x$ is revealed, and an online eavesdropper gains negligible advantage. However, because user passwords are drawn from low-entropy spaces, an adversary who compromises the server's verifier database $(s, v)$ can still perform offline dictionary guessing—distinguishing aPAKE from an unconditional zero-knowledge proof over a high-entropy witness.

---

## II. Related Work

| Scheme / Literature | Mechanism | Primary Strength | Audited Limitation / Gap |
| :--- | :--- | :--- | :--- |
| **Bellovin & Merritt (IEEE S&P 1992)** | Encrypted Key Exchange (EKE) | Introduced password-authenticated key exchange | Balanced PAKE; server stores password-equivalent secret |
| **Wu (Stanford / IETF RFC 2945, 1998)** | SRP-3 / SRP-6a (Augmented PAKE) | Server stores salted verifier $v = g^x \bmod N$; mutual proof $(M_1, M_2)$ | Does not prevent offline dictionary attacks on weak passwords if $(s, v)$ is stolen |
| **Taylor et al. (IETF RFC 5054, 2007)** | TLS-SRP Groups & Test Vectors | Standardized safe primes (1024–8192 bit) and padding (`PAD()`) | Defines SHA-1 by default; requires SHA-256 upgrade & strict subgroup checks |
| **Percival (BSDCan 2009)** | `scrypt` Memory-Hard KDF | Increases hardware/GPU cost of offline cracking | Conventional deployment still sends plaintext password to server |
| **This Work** | **SRP-6a (2048-bit + SHA-256) + HKDF + AES-GCM-256 + Session/Rate Controls** | No password on wire, no direct verifier impersonation, mutual proof, AEAD channel | Pure-Python BigInt arithmetic (~28–43 ms CPU); offline guessing still possible on weak passwords |

---

## III. Proposed System Architecture

The system comprises six integrated modules:
1. **Group Parameters (`srp_params.py`):** RFC 5054 Appendix A.3 2048-bit safe prime $N = 2q + 1$ ($g = 2$), fixed-width 256-byte padding `PAD()`, SHA-256 hashing (`FIPS 180-4`), multiplier $k = H(N \parallel PAD(g))$, RFC 2945 group-bound evidence $M_1$, and `HKDF-SHA256`.
2. **Client Prover (`srp_client.py`):** Computes $x = H(s \parallel H(I \parallel \text{':'} \parallel P))$ and $v = g^x \bmod N$ during registration; conducts 2-RTT handshake (`A`, `M1`, `M2` check); scrubs temporary state $(a, S, P)$; encrypts messages with AES-GCM-256.
3. **Server Verifier & State Controls (`srp_server.py`):** Stores only `(username, salt, verifier)` in parameterized SQLite (`SRPDatabase`), blocks duplicate usernames, issues HMAC-derived dummy challenges for unknown users to prevent enumeration, enforces sliding-window `RateLimiter`, and manages 256-bit TTL-bound `SessionManager` tokens with logout revocation.
4. **Attack Simulator (`attack_simulator.py`):** Validates 12 offensive security scenarios.
5. **Benchmark Engine (`benchmark.py`):** Executes 40-trial statistical measurements.
6. **Research Dashboard (`app.py`):** Interactive Streamlit laboratory for live handshakes, DB inspection, attack testing, and benchmarking.

### Core Protocol Equations

**Registration (Client):**
$$x = H(s \parallel H(I \parallel \text{":"} \parallel P)), \qquad v = g^x \bmod N$$

**Ephemeral Exchange & Shared Secret:**
$$A = g^a \bmod N, \qquad B = (k \cdot v + g^b) \bmod N, \qquad u = H(PAD(A) \parallel PAD(B))$$
$$S_{\text{client}} = (B - k \cdot g^x)^{a + u \cdot x} \bmod N = g^{b(a + u x)} \bmod N = (A \cdot v^u)^b \bmod N = S_{\text{server}}$$

**Mutual Proofs & AEAD Key:**
$$K = H(PAD(S)), \qquad M_1 = H\big((H(PAD(N)) \oplus H(PAD(g))) \parallel H(I) \parallel s \parallel PAD(A) \parallel PAD(B) \parallel K\big)$$
$$M_2 = H(PAD(A) \parallel M_1 \parallel K), \qquad K_{\text{enc}} = \text{HKDF-SHA256}(K, s, \text{"srp6a-aes-gcm-256"})$$

---

## IV. Experimental Setup

All experiments were executed locally on Windows 11 using **Python 3.11.2**, `cryptography 48.0.0`, `streamlit 1.65.0`, and `pandas 2.2.2`.
- **Cryptographic Validation:** Primality and generator order verification on the 2048-bit group, plus exact numerical verification against the official **RFC 5054 Appendix B** test vector.
- **Benchmark Methodology:** 40 repeated trials per scheme measuring local in-process CPU execution time (`time.perf_counter()`), reporting Mean, Median, Standard Deviation, Min, Max, and 95th Percentile (P95). All measurements explicitly exclude wide-area TCP/TLS network round-trip latency.
- **Baselines:** HTTP Basic (Base64 + constant-time compare), Local HMAC-SHA256 token verification (CPU-only baseline, explicitly not a real-world OAuth IdP redirect measurement), Salted `PBKDF2-HMAC-SHA256` (100,000 iterations), and Memory-Hard `scrypt` ($N=16384, r=8, p=1$).

---

## V. Empirical Results

### 5.1 Comparative Local CPU Latency (40 Trials)

| Authentication Scheme | Measurement Scope | Mean (ms) | Median (ms) | Stdev (ms) | P95 (ms) | Mutual Auth |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **HTTP Basic (Plaintext)** | Local CPU Base64 + compare | 0.0059 | 0.0046 | 0.0053 | 0.0098 | NO |
| **Local HMAC Token Check** | Local CPU HMAC-SHA256 only (Non-Network) | 0.0105 | 0.0098 | 0.0023 | 0.0135 | Partial |
| **PBKDF2-HMAC-SHA256 (100k)** | Server CPU hash verify only | 82.15 | 75.19 | 16.33 | 112.75 | NO |
| **Salted `scrypt` (N=16384)** | Server CPU hash verify only | 98.88 | 90.37 | 16.74 | 129.19 | NO |
| **SRP-6a (2048-bit + SHA-256)** | **Full 2-RTT protocol CPU (Client + Server)** | **43.47** | **41.90** | **5.68** | **51.46** | **YES ($M_1, M_2$)** |

**SRP-6a Sub-Operation Breakdown (40 Trials):**
- Registration (`generate_registration_bundle` + SQLite insert): **5.70 ms** (Median: 5.52 ms)
- Client Protocol Compute (Phases 1 + 2 + 3): **24.29 ms** (Median: 23.41 ms)
- Server Protocol Compute (Phases 1 + 2): **19.18 ms** (Median: 19.20 ms)
- `AES-GCM-256` Encrypt (128B payload): **0.0499 ms** | Decrypt: **0.0429 ms**

### 5.2 Offline Dictionary Guessing Experiment (Stolen Verifier)
- **Weak Password (`"password"`):** Recovered offline in **1 attempt** at **4.88 ms/guess** (~204.9 guesses/sec in single-threaded Python).
- **Strong Passphrase (`"ZeroKnowledge2026!Dissertation"`):** **0/46** wordlist matches at **5.181 ms/guess**.

---

## VI. Formal Security Audit

An independent 12-scenario audit confirmed:
1. **Stolen Verifier Direct Impersonation:** **Rejected** — possessing $(s, v)$ does not enable computing $S$ or $M_1$ without $x$.
2. **Offline Dictionary Guessing:** **Feasible against weak passwords**; mitigated (not prevented) by 2048-bit modular exponentiation cost and unique salts blocking rainbow tables.
3. **Packet Replay & Same-Session State Replay:** **Rejected** — fresh 256-bit server scalars $b$ and strict session state transitions invalidate captured $M_1$ proofs.
4. **Active MitM Modification:** **Rejected** — tampering with $A$ or $B$ alters $u = H(PAD(A) \parallel PAD(B))$, breaking $S_c = S_s$ and $M_1$.
5. **Rogue / Phishing Server:** **Detected** — client verifies $M_2 = H(PAD(A) \parallel M_1 \parallel K)$ in constant time before trusting the session.
6. **Out-of-Range & Small-Subgroup Elements:** **Rejected** — strict checks enforce $0 < A, B < N$, $A, B \bmod N \neq 0$, and non-zero bases $(B - k g^x) \bmod N \neq 0$, $(A v^u) \bmod N \neq 0$.
7. **Anti-Enumeration & Generic Failures:** Unknown usernames receive deterministic HMAC-based challenges and fail identically to wrong passwords.
8. **Session & AEAD Integrity:** Manipulated/expired tokens fail `SessionManager` validation; modified ciphertexts raise `InvalidTag`; reused 96-bit nonces are rejected; 5 consecutive failures trigger `RateLimiter` lockout.

---

## VII. Discussion and Limitations

1. **Synopsis Latency Variance:** The initial project synopsis projected `11.8 ms` for SRP-6a. Our empirical pure-Python 3.11 measurement in the committed dataset is `43.47 ms` mean (`34.02 ms` min, `51.46 ms` P95; ~28–43 ms across runs depending on CPU load) due to Python `pow()` overhead across 2048-bit modular exponentiations without native C/GMP/OpenSSL bindings, and excludes real network RTT.
2. **Offline Dictionary Risk:** Unlike OPAQUE or Argon2id-hardened aPAKE, standard SHA-256 SRP-6a allows fast GPU testing of $v' = g^{x'} \bmod N$ if weak passwords are permitted.
3. **Transport Requirement:** Production deployments must layer SRP-6a over TLS 1.3 to shield usernames, salts, and session tokens from metadata analysis.
4. **Single-Node State:** `RateLimiter` and `SessionManager` are in-memory structures suitable for single-process demonstration.

---

## VIII. Conclusion and Future Work

This work delivers an audited, end-to-end SRP-6a authentication system validated against RFC 5054 test vectors, 14 automated unit/integration tests, 12 adversarial security scenarios, and 40-trial empirical benchmarks. Future work includes integrating `Argon2id` into client-side $x$ derivation to raise offline dictionary resistance, migrating modular exponentiation to C/OpenSSL bindings for sub-15 ms native latency, and implementing distributed Redis-backed session/rate-limit stores over TLS 1.3.
