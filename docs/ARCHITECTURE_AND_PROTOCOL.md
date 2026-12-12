# System Architecture, Cryptographic Protocol, Database Schema, API & Viva Guide

## 1. System Architecture

The implementation follows a modular 6-component client-server architecture:

1. **Cryptographic Group & Primitives (`srp_params.py`)**
   - Defines RFC 5054 Appendix A.3 2048-bit safe prime modulus $N = 2q + 1$ and generator $g = 2$.
   - Implements fixed-width big-endian integer padding (`PAD()` to 256 bytes), SHA-256 hashing (`FIPS 180-4`), multiplier $k = H(N \parallel PAD(g))$, scrambling parameter $u = H(PAD(A) \parallel PAD(B))$, RFC 2945 group-bound evidence $M_1, M_2$, and HKDF-SHA256 (`RFC 5869`) key derivation.
2. **Client Prover Engine (`srp_client.py`)**
   - Computes private exponent $x = H(s \parallel H(I \parallel \text{':'} \parallel P))$ and registration verifier $v = g^x \bmod N$.
   - Executes state-enforced SRP-6a handshake, validates server $B$ and $M_2$, scrubs ephemeral secrets $(a, S, P)$, and handles AES-GCM-256 encrypted messaging with unique 96-bit nonces and AAD.
3. **Server Verifier, Database, Rate Limiter & Session Manager (`srp_server.py`)**
   - `SRPDatabase`: Parameterized SQLite storage holding only `(id, username, salt_hex, verifier_hex, created_at)` and rejecting duplicate registrations.
   - `RateLimiter`: Sliding-window failed-attempt limiter mitigating online brute-force attacks.
   - `SessionManager`: Issues 256-bit unpredictable session tokens (`secrets.token_urlsafe(32)`), stores SHA-256 token digests with TTL expiration, enforces revocation on logout, and gates protected AES-GCM routes.
   - `SRPServerSession`: State-enforced server handshake with anti-user-enumeration dummy challenges, constant-time `M1` verification, and ephemeral secret scrubbing.
4. **Security Validation & Attack Simulator (`attack_simulator.py`, `run_attack_tests.py`)**
   - Implements 12 reproducible adversarial test scenarios covering protocol, database, session, and AEAD security.
5. **Empirical Benchmark Engine (`benchmark.py`, `run_experiments_and_output.py`)**
   - Executes repeated 40-trial CPU latency benchmarks across SRP-6a and conventional cryptographic baselines, exporting JSON and CSV artifacts.
6. **Interactive Research Dashboard (`app.py`)**
   - 6-tab Streamlit application providing interactive registration, login, handshake inspection, mutual proof testing, protected AES-GCM messaging with tamper/replay buttons, verifier DB dump view, 12-scenario attack lab, benchmark dashboard, and research analysis.

---

## 2. Cryptographic Protocol Specification

### 2.1 Group & Primitives
- **Modulus ($N$):** RFC 5054 2048-bit safe prime (`256` bytes), where $N = 2q + 1$ and both $N$ and $q$ are prime.
- **Generator ($g$):** $2$, verified primitive root ($\text{ord}_N(2) = 2q$, $2^2 \not\equiv 1 \pmod N$, $2^q \equiv N - 1 \pmod N$).
- **Hash ($H$):** SHA-256 (32-byte digest).
- **Multiplier ($k$):** $k = H(PAD(N) \parallel PAD(g))$.

### 2.2 Registration Phase (Client $\rightarrow$ Server)
1. Client generates 128-bit random salt $s \leftarrow \{0,1\}^{128}$.
2. Client derives $x = H(s \parallel H(I \parallel \text{":"} \parallel P))$.
3. Client computes $v = g^x \bmod N$ and discards $P$ and $x$.
4. Server validates $1 < v < N$, verifies username format, rejects duplicates, and stores $(I, s, v)$.

### 2.3 Authentication & Mutual Proof Phase
1. **Client Hello:** Client picks random 256-bit $a \in [2^{255}, 2^{256}-1]$, computes $A = g^a \bmod N$, and sends $(I, A)$.
2. **Server Challenge:** Server checks `RateLimiter`, validates $0 < A < N$, loads $(s, v)$ (or generates deterministic HMAC-derived dummy $(s, v)$ if unknown), picks random 256-bit $b \in [2^{255}, 2^{256}-1]$, computes $B = (k \cdot v + g^b) \bmod N$, and returns $(s, B)$.
3. **Key Derivation & Client Proof:**
   - Both compute $u = H(PAD(A) \parallel PAD(B))$ and abort if $u = 0$.
   - Client checks $0 < B < N$ and $(B - k \cdot g^x) \bmod N \neq 0$, then computes:
     $$S_c = (B - k \cdot g^x)^{a + u \cdot x} \bmod N, \quad K_c = H(PAD(S_c))$$
   - Server checks $(A \cdot v^u) \bmod N \neq 0$, then computes:
     $$S_s = (A \cdot v^u)^b \bmod N, \quad K_s = H(PAD(S_s))$$
   - Client sends:
     $$M_1 = H((H(PAD(N)) \oplus H(PAD(g))) \parallel H(I) \parallel s \parallel PAD(A) \parallel PAD(B) \parallel K_c)$$
4. **Server Verification & Mutual Proof:**
   - Server compares $M_1$ in constant time (`secrets.compare_digest`), rejects unknown users generically, creates a 256-bit session token with TTL, scrubs $(b, v, S_s)$, and sends:
     $$M_2 = H(PAD(A) \parallel M_1 \parallel K_s), \quad \text{token}$$
   - Client verifies $M_2$ in constant time, scrubs $(a, S_c, P)$, and derives the AES-GCM-256 key via `HKDF-SHA256(ikm=K, salt=s, info=b"srp6a-aes-gcm-256")`.

---

## 3. Database Schema (`SRPDatabase`)

```sql
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    salt_hex TEXT NOT NULL,
    verifier_hex TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

- **Parameterization:** All `INSERT`, `SELECT`, and `DELETE` queries use `?` parameter placeholders.
- **Duplicate Prevention:** `UNIQUE` constraint on `username`; `register_user` catches `sqlite3.IntegrityError` and returns `False` without overwriting existing records.

---

## 4. Module API Reference

### `srp_client.SRPClient`
- `generate_registration_bundle(username, password, salt_bytes=16) -> (username, salt, verifier)`
- `start_authentication() -> (username, A)`
- `process_challenge(salt, B) -> M1`
- `verify_server_evidence(M2) -> bool`
- `encrypt_session_message(plaintext, aad=None) -> {"nonce_hex", "ciphertext_hex"}`
- `decrypt_session_message(nonce_hex, ciphertext_hex, aad=None) -> str`
- `logout() -> None`

### `srp_server`
- `SRPDatabase(db_path)` -> `register_user`, `get_user`, `dump_database`, `clear_database`, `close`
- `RateLimiter(max_attempts=5, window_seconds=60.0)` -> `check_allowed`, `record_failure`, `record_success`, `reset`
- `SessionManager(default_ttl_seconds=1800.0)` -> `create_session`, `validate_session`, `revoke_session`, `encrypt_protected_message`, `decrypt_protected_message`
- `SRPServerSession(db, rate_limiter=None, session_manager=None, session_ttl=1800.0)` -> `handle_client_init`, `verify_client_evidence`, `encrypt_session_message`, `decrypt_session_message`, `logout`

---

## 5. Known Limitations

1. **Offline Dictionary Risk on Compromised Verifier DB:** SRP-6a does not prevent offline dictionary guessing if $(s, v)$ is stolen. High-entropy passwords or memory-hard KDF hardening (e.g., Argon2id before $x$ derivation) are required for weak-password resilience.
2. **Transport Layer Scope:** The prototype runs locally in-process / via Streamlit HTTP. Production deployment MUST wrap the protocol inside TLS 1.3 to protect metadata (`username`, `salt`), session tokens, and prevent denial-of-service / active stripping.
3. **Pure-Python Modular Arithmetic Latency:** Python `pow()` on 2048-bit integers yields ~28 ms full handshake CPU latency vs ~11.8 ms achievable with native C/GMP/OpenSSL extensions.
4. **In-Memory Rate Limiter & Session Store:** `RateLimiter` and `SessionManager` store state in process memory for single-node evaluation; multi-worker production deployments require shared Redis/database backing.

---

## 6. Viva-Voce Preparation Questions & Answers

1. **Q: Is SRP-6a strictly a Zero-Knowledge Proof (ZKP)?**  
   **A:** Formally, SRP-6a is an **Augmented Password-Authenticated Key Exchange (aPAKE)**. While no password or password-equivalent is sent on the wire and online eavesdroppers learn nothing, passwords come from low-entropy human spaces. If an attacker steals $(s, v)$, they can test candidate passwords offline by computing $v' = g^{x'} \bmod N$, which distinguishes aPAKE from an unconditional ZKP over a high-entropy witness.

2. **Q: What does a stolen database actually give an attacker in SRP-6a?**  
   **A:** The attacker gets $(I, s, v)$. They **cannot** authenticate directly by submitting $v$, because computing $S$ and $M_1$ requires knowing $x$. To recover $x$, they must either solve the 2048-bit Discrete Logarithm Problem (infeasible) or execute an offline dictionary attack costing one 2048-bit modular exponentiation per guess (measured at ~2.63 ms/guess in Python).

3. **Q: Why must the server reject $A \equiv 0 \pmod N$ and the client reject $B \equiv 0 \pmod N$ or $B \equiv k \cdot g^x \pmod N$?**  
   **A:** If an attacker sends $A = 0$ or a multiple of $N$, then $(A \cdot v^u)^b \bmod N$ becomes $0$, forcing a predictable shared secret $S = 0$ regardless of the password. Similarly, if a rogue server sends $B = k \cdot g^x \bmod N$, then $(B - k \cdot g^x) \equiv 0 \pmod N$, collapsing $S_c$ to $0$. Strict range validation $0 < A, B < N$ and non-zero base checks eliminate these small-subgroup and degenerate-secret attacks.

4. **Q: Why is `HKDF-SHA256` used to derive the AES-GCM key instead of using $K$ directly?**  
   **A:** $K = H(PAD(S))$ is already hashed inside $M_1$ and $M_2$ during authentication. Deriving a domain-separated key via `HKDF-SHA256(K, salt, info=b"srp6a-aes-gcm-256")` ensures cryptographic key separation between authentication evidence and AEAD payload encryption.

5. **Q: Why is nonce reuse catastrophic in AES-GCM, and how does this project prevent it?**  
   **A:** Reusing a 96-bit nonce under the same AES-GCM key leaks the XOR of plaintexts and allows recovery of the GHASH authentication key $H_{gcm}$ (forging tags). Our implementation generates fresh 96-bit nonces via `secrets.token_bytes(12)`, tracks sent nonces to prevent collisions, and records seen peer nonces to reject replayed or reused nonces.
