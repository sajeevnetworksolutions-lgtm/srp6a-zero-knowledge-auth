# 15-Slide M.Tech Academic Presentation Outline — AegisSRP

**Title:** *AegisSRP: SRP-6a Password Authentication & Secure Messaging Platform via 2048-Bit Safe Prime Groups*

---

### Slide 1: Title & Project Identity
- **Content:** Project title, scholar details, department/specialization, guide name, GitHub repository (`sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth`), and standards referenced (RFC 2945, RFC 5054, FIPS 180-4, RFC 5869).
- **Visual:** AegisSRP logo badge + high-level tagline (*Zero-Exposure Identity & Encrypted Messaging*).

### Slide 2: Motivation & Problem Statement
- **Content:** Why conventional web authentication fails: (1) plaintext passwords traverse TLS termination proxies, logs, and phishing endpoints; (2) leaked salted hash databases (`bcrypt`, `PBKDF2`) expose password-equivalent secrets to GPU cracking clusters.
- **Visual:** Two-column threat diagram showing wire interception/phishing and offline DB hash cracking.

### Slide 3: Literature Review & Gap Analysis
- **Content:** Evolution from Bellovin & Merritt EKE (1992, balanced PAKE) $\rightarrow$ Wu SRP-3/6a (1998, verifier-based aPAKE) $\rightarrow$ Taylor RFC 5054 (2007, standardized groups) $\rightarrow$ Percival `scrypt` (2009, memory-hard hashing) $\rightarrow$ **This Work** (end-to-end Python SRP-6a + HKDF + AES-GCM-256 + security controls + SaaS UI).
- **Visual:** Concise comparative literature table.

### Slide 4: Specific Objectives
- **Content:** (1) RFC 5054 2048-bit safe prime + SHA-256 SRP-6a core; (2) Zero password/exponent transmission; (3) Verifier-only SQLite storage with duplicate & enumeration defenses; (4) Mutual $M_1/M_2$ authentication; (5) HKDF-SHA256 + AES-GCM-256 channel with rate limiting & session TTL; (6) AegisSRP SaaS UI, 12-scenario attack lab, and 40-trial benchmarks.

### Slide 5: Cryptographic Classification — aPAKE vs. Formal ZKP
- **Content:** Clear academic distinction: SRP-6a is an **Augmented PAKE (aPAKE)**, not an unconditional zero-knowledge proof for low-entropy passwords. Explain what is hidden on the wire ($P, x$) vs. what remains testable offline if $(s, v)$ is stolen.
- **Visual:** Comparison callout box (*Online Eavesdropper vs. Compromised Verifier DB*).

### Slide 6: System Architecture (6-Module Design)
- **Content:** Architecture mapping `srp_params.py` (Group/HKDF) $\leftrightarrow$ `srp_client.py` (`SRPClient`) $\leftrightarrow$ `srp_server.py` (`SRPDatabase`, `RateLimiter`, `SessionManager`, `SRPServerSession`) $\leftrightarrow$ `attack_simulator.py` & `benchmark.py` $\leftrightarrow$ `app.py` / `ui_styles.py`.
- **Visual:** Clean modular block diagram.

### Slide 7: Mathematical Formulation — Registration & Ephemeral Exchange
- **Content:** Safe prime $N = 2q + 1$, $g = 2$, $k = H(N \parallel PAD(g))$; registration $x = H(s \parallel H(I \parallel \text{':'} \parallel P))$, $v = g^x \bmod N$; ephemeral keys $A = g^a \bmod N$, $B = (kv + g^b) \bmod N$, scrambler $u = H(PAD(A) \parallel PAD(B))$.
- **Visual:** Sequence flow showing Registration vs. 2-RTT Handshake.

### Slide 8: Mathematical Proof — Shared Secret Equality & Mutual Proofs
- **Content:** Step-by-step derivation proving $S_{\text{client}} = (B - k g^x)^{a+ux} \equiv g^{b(a+ux)} \equiv (A v^u)^b = S_{\text{server}} \pmod N$; RFC 2945 $M_1$ group-bound proof and $M_2$ server proof with constant-time `secrets.compare_digest`.
- **Visual:** Highlighted equations and `S_c == S_s` proof box.

### Slide 9: Post-Authentication Channel — HKDF-SHA256 & AES-GCM-256
- **Content:** Key separation $K_{\text{enc}} = \text{HKDF-SHA256}(K, s, \text{b"srp6a-aes-gcm-256"})$, unique 96-bit nonces (`_used_nonces`, `_seen_peer_nonces`), identity-bound AAD, and `InvalidTag` integrity enforcement.
- **Visual:** Data-flow diagram from $S \rightarrow K \rightarrow K_{\text{enc}} \rightarrow$ `(Nonce, Ciphertext+Tag)`.

### Slide 10: Application & Database Security Hardening
- **Content:** Parameterized SQLite (`UNIQUE` duplicate rejection), HMAC dummy challenges (anti-enumeration), sliding-window `RateLimiter` (5 failures/60s), SHA-256-hashed 256-bit session tokens with TTL & revocation, and ephemeral scrubbing (`a, b, S, v, P`).

### Slide 11: AegisSRP SaaS Application Showcase
- **Content:** Screenshots of the dark-navy SaaS interface (`docs/screenshots/auth_portal.png` and `docs/screenshots/secure_messaging_aead.png`) covering Auth Portal, User Dashboard, Secure Messaging, Security Center, Research & Evaluation, and Admin Console.

### Slide 12: 12-Scenario Attack Simulation & Stolen-Verifier Audit
- **Content:** Summary table of all 12 scenarios (`12/12 PASS`): stolen verifier impersonation, offline dictionary attack (honest finding: weak `"password"` cracked in 1 guess at `2.046 ms`, strong passphrase resisted 0/46 at `2.086 ms/guess`), MitM, replay, phishing server, subgroup/out-of-range injection, token tampering, AEAD tamper (`InvalidTag`), nonce reuse, and rate limiting.

### Slide 13: Empirical Performance Benchmarks (40 Trials, Local CPU)
- **Content:** Table & bar chart from `results_summary.json`: SRP-6a (`18.01 ms` mean uncontested; `~26.82 ms` under browser load; `2.11 ms` registration; `0.0285 ms` AES-GCM encrypt) vs. `PBKDF2 100k` (`29.75 ms`), `scrypt N=16384` (`35.66 ms`), `Local HMAC Check` (`0.0045 ms`), `HTTP Basic` (`0.0030 ms`). Honest discussion of `11.8 ms` native synopsis estimate vs. pure-Python measurements.

### Slide 14: Automated Testing & Fresh-Clone Independent Verification
- **Content:** `python test_srp.py` (`17/17 PASS`, including RFC 5054 Appendix B vector match, 2048-bit Miller-Rabin & order checks, 6-thread concurrency, 64 KB AEAD, and `AppTest` UI workflow) + clean fresh-clone `.venv` verification (`17/17` in `8.749s`, live port `8502` HTTP `200`).

### Slide 15: Conclusion, Limitations & Future Work
- **Content:** Summary of achievements; honest limitations (offline guessing on weak passwords, TLS 1.3 transport requirement, pure-Python `pow()` overhead, single-node memory state); future work (`Argon2id` client KDF stretching, C/GMP acceleration, Redis-backed sessions).
