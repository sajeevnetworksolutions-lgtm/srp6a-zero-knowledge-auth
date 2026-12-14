# Technical Explanation — AegisSRP (SRP-6a Authentication & Secure Messaging)

## 1. Problem Statement

Conventional web and enterprise applications rely heavily on password-based authentication transmitted over TLS and verified against salted password hashes (`PBKDF2`, `bcrypt`, `scrypt`) stored on the server. This traditional architecture introduces two critical security risks:
1. **Wire and Endpoint Password Exposure:** Because the client transmits the plaintext password (or a reusable password-equivalent token) to the server during login, any TLS termination proxy, compromised server middleware, application log, or rogue phishing endpoint gains direct access to the user's credential.
2. **Database Dump Vulnerability:** Storing salted password hashes means an attacker who exfiltrates the user database obtains password-equivalent verifiers that can be attacked offline at massive parallelism using GPU cracking clusters (e.g., Hashcat), recovering weak and reused passwords across services.

---

## 2. Project Objectives

1. Implement **SRP-6a** over the standardized **RFC 5054 2048-bit safe prime group** ($N = 2q + 1, g = 2$) using **SHA-256 (FIPS 180-4)**.
2. Eliminate transmission of plaintext passwords and secret exponents over the network during both registration and login.
3. Replace stored password hashes with salted modular verifiers $v = g^x \bmod N$, preventing direct user impersonation from stolen database records while enforcing duplicate-username protection and anti-enumeration.
4. Enforce **mutual cryptographic authentication** ($M_1$ from client, $M_2$ from server) using constant-time digest comparison to detect active Man-in-the-Middle (MitM) modification and rogue phishing servers.
5. Derive a domain-separated **AES-GCM-256** channel key via **HKDF-SHA256 (RFC 5869)** with unique 96-bit nonces, AAD identity binding, replay rejection, rate limiting, and TTL-governed session revocation.
6. Package the protocol in a production-style cybersecurity SaaS application (**AegisSRP**) paired with a 12-scenario adversarial validation lab and 40-trial statistical benchmarks.

---

## 3. Existing System vs. Proposed System

| Aspect | Existing Conventional Systems (`bcrypt` / `PBKDF2` over TLS) | Proposed System (**AegisSRP / SRP-6a**) |
| :--- | :--- | :--- |
| **Credential Sent on Wire** | Plaintext password sent to server endpoint | **None** — only public ephemeral $A$ and proof $M_1$ are transmitted |
| **Server Database Record** | `(username, salt, H(salt, password))` | `(username, salt, verifier v = g^x mod N)` |
| **Direct Impersonation from DB Leak** | Possible if hash is weak or unsalted/reused; server code receives raw password | **Blocked** — possessing $v$ alone cannot compute $S$ or $M_1$ without $x$ |
| **Offline Dictionary Guessing** | Vulnerable via GPU hash crackers | **Still possible on weak passwords** via $v' = g^{x'} \bmod N$, slowed by 2048-bit modular exponentiation & unique salts |
| **Server Authentication** | Relies solely on TLS X.509 certificate | **Mutual cryptographic proof ($M_2$)** proves server holds $v$ |
| **Post-Auth Application Channel** | Separate TLS session only | TLS-ready + application-layer **HKDF + AES-GCM-256** with nonce-reuse guard |

---

## 4. System Architecture

The platform is organized into six cohesive modules:
1. **`srp_params.py` (Group & Primitives):** RFC 5054 2048-bit modulus $N$, generator $g=2$, `PAD()` fixed 256-byte big-endian conversion, `SRPGroup` (enabling RFC 5054 Appendix B vector checks), SHA-256 helpers, $k$, $u$, RFC 2945 $M_1$, $M_2$, input validators, and `HKDF-SHA256`.
2. **`srp_client.py` (`SRPClient`):** Registration bundle generator, state-machine-enforced handshake (`INIT` $\rightarrow$ `CHALLENGE_STARTED` $\rightarrow$ `PROOF_GENERATED` $\rightarrow$ `AUTHENTICATED`), degenerate-key rejection, ephemeral scrubbing, and AES-GCM-256 encryption/decryption.
3. **`srp_server.py` (`SRPDatabase`, `RateLimiter`, `SessionManager`, `SRPServerSession`):** Parameterized SQLite verifier database (duplicate-safe, anti-enumeration dummy challenge generator), sliding-window rate limiter (5 attempts / 60s), SHA-256-hashed 256-bit session token store with TTL expiration and logout revocation, and protected AEAD routes.
4. **`attack_simulator.py` (`AttackSimulator`):** 12 independent attack validation scenarios.
5. **`benchmark.py` (`AuthBenchmark`):** 40-trial statistical CPU profiler with CSV export.
6. **`app.py` & `ui_styles.py` (AegisSRP Frontend):** Dark-navy cybersecurity SaaS UI unifying Authentication Portal, User Dashboard, Secure Messaging, Security Center, Research & Evaluation, and Admin / Research Console.

---

## 5. SRP-6a Mathematical Working

### 5.1 Group Configuration (RFC 5054 Appendix A.3)
- Safe prime $N = 2q + 1$ ($2048$ bits, $256$ bytes), where both $N$ and Sophie Germain prime $q$ pass Miller-Rabin primality tests.
- Generator $g = 2$, verified full-order primitive root ($2^2 \not\equiv 1 \pmod N$ and $2^q \equiv N - 1 \pmod N$).
- Multiplier parameter:
  $$k = H(PAD(N) \parallel PAD(g))$$
  where $PAD(\cdot)$ left-pads big-endian integers to `N_LEN = 256` bytes.

### 5.2 Registration Phase (Client-Side)
1. Generate 128-bit cryptographically random salt $s \leftarrow \text{secrets.token\_bytes}(16)$.
2. Derive private password exponent (RFC 5054 Section 2.6):
   $$x = H\big(s \parallel H(I \parallel \text{":"} \parallel P)\big)$$
   (`validate_username` forbids `:` in $I$ to prevent canonicalization collisions).
3. Compute verifier:
   $$v = g^x \bmod N \qquad (1 < v < N)$$
4. Transmit $(I, s, v)$ to server; discard $P$ and $x$.

### 5.3 Client-Server Ephemeral Exchange & Shared Secret
1. **Client $\rightarrow$ Server:** Pick random 256-bit $a \in [2^{255}, 2^{256}-1]$, compute $A = g^a \bmod N$, send $(I, A)$.
2. **Server $\rightarrow$ Client:** Validate $0 < A < N$ and $A \bmod N \neq 0$. Pick random 256-bit $b \in [2^{255}, 2^{256}-1]$, compute:
   $$B = (k \cdot v + g^b) \bmod N$$
   and return $(s, B)$ (issuing deterministic HMAC-derived dummy $(s, B)$ if $I$ does not exist).
3. **Scrambling Parameter:** Client validates $0 < B < N$ and $B \bmod N \neq 0$. Both independently compute:
   $$u = H(PAD(A) \parallel PAD(B)), \qquad u \neq 0$$
4. **Shared Secret Proof of Equality:**
   - Client checks $(B - k \cdot g^x) \bmod N \neq 0$ and computes:
     $$S_{\text{client}} = (B - k \cdot g^x)^{a + u \cdot x} \bmod N = (k \cdot g^x + g^b - k \cdot g^x)^{a + u \cdot x} \bmod N = g^{b(a + u x)} \bmod N$$
   - Server checks $(A \cdot v^u) \bmod N \neq 0$ and computes:
     $$S_{\text{server}} = (A \cdot v^u)^b \bmod N = (g^a \cdot g^{u x})^b \bmod N = g^{(a + u x)b} \bmod N = g^{b(a + u x)} \bmod N$$
   - Therefore:
     $$S_{\text{client}} \equiv S_{\text{server}} \pmod N$$
5. **Session Key:** $K = H(PAD(S))$ (`32` bytes).

---

## 6. $M_1$ and $M_2$ Mutual Verification

To confirm key agreement and prevent rogue servers before exposing any application session:
- **Client Evidence ($M_1$, RFC 2945 group-bound construction):**
  $$M_1 = H\big((H(PAD(N)) \oplus H(PAD(g))) \parallel H(I) \parallel s \parallel PAD(A) \parallel PAD(B) \parallel K\big)$$
  Server verifies $M_1$ using constant-time `secrets.compare_digest` (and verifies `_user_exists`). Upon success, server issues a 256-bit session token (`secrets.token_urlsafe(32)`) and scrubs `(b, v, S)`.
- **Server Evidence ($M_2$):**
  $$M_2 = H(PAD(A) \parallel M_1 \parallel K)$$
  Client verifies $M_2$ using `secrets.compare_digest`. Any mismatch raises `PermissionError` (detecting a rogue server that lacks $v$) and scrubs all secrets. On success, client scrubs `(a, S, P)`.

---

## 7. HKDF-SHA256 & AES-256-GCM

### 7.1 Key Separation via HKDF-SHA256 (RFC 5869)
Rather than reusing $K$ (which was hashed inside $M_1$ and $M_2$) directly as a block-cipher key, both endpoints derive a dedicated 256-bit AEAD key:
$$K_{\text{enc}} = \text{HKDF-SHA256}\big(\text{ikm}=K,\ \text{salt}=s,\ \text{info}=\text{b"srp6a-aes-gcm-256"},\ \text{length}=32\big)$$

### 7.2 Authenticated Encryption with AES-256-GCM
- **Unique 96-bit Nonce:** Each encryption generates `nonce = secrets.token_bytes(12)` checked against `_used_nonces`.
- **Identity-Bound AAD:** Associated Authenticated Data defaults to `username.encode("utf-8")` (or caller-supplied context), preventing cross-identity ciphertext transplantation.
- **Integrity & Replay Defense:** Receivers validate `len(nonce) == 12`, reject any nonce already in `_seen_peer_nonces` (`ValueError`), and verify the 128-bit GCM authentication tag (`InvalidTag` on any bit modification).

---

## 8. Security Mechanisms & Honest Limitations

### Implemented Security Mechanisms
- **Strict Range & Subgroup Checks:** Rejects `0`, negative, `>= N`, and degenerate bases forcing $S = 0$.
- **Constant-Time Verification:** Uses `secrets.compare_digest` for $M_1$, $M_2$, and baseline comparisons.
- **Anti-User Enumeration:** Dummy challenges prevent distinguishing unknown usernames from wrong passwords.
- **Duplicate Registration Prevention:** Parameterized `INSERT` rejects existing usernames rather than overwriting.
- **Rate Limiting & Session Lifecycle:** 5-attempt/60s sliding window, SHA-256-hashed token storage, TTL expiration, logout revocation, and ephemeral secret scrubbing.

### Honest Cryptographic Classification & Limitations
1. **aPAKE vs. Formal Zero-Knowledge Proof:** SRP-6a is formally an **Augmented PAKE (aPAKE)**, not an unconditional zero-knowledge proof for low-entropy secrets. Online observers learn nothing, and a leaked verifier $v$ cannot be used directly to log in, **but** an attacker holding $(s, v)$ can test password guesses offline via $v' = g^{x'} \bmod N$.
2. **Offline Dictionary Risk:** Weak passwords (e.g., `"password"`) crack offline in 1 attempt (`~2.05 ms/guess` in Python; faster in native C/GPU). Strong passphrases or client-side memory-hard stretching (Argon2id) are required for offline breach resilience.
3. **Transport Layer:** Production deployment must run inside **TLS 1.3** to shield metadata (`username`, `salt`), session tokens, and UI traffic.
4. **In-Memory Session/Rate State:** Single-node memory structures; distributed deployments require Redis or database-backed stores.
5. **Pure-Python Latency:** Local CPU handshake averages `18.01 ms` uncontested (`~26.82 ms` under browser load) vs. `11.8 ms` achievable in native C/OpenSSL/GMP.
