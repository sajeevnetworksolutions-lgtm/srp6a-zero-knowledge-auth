# M.Tech Viva-Voce Technical Questions & Answers (65 Questions)
**Project:** AegisSRP — SRP-6a Password Authentication & Secure Messaging System

---

## Part A: Cryptography & Protocol Design (Q1–Q15)

**Q1. What is SRP-6a, and how does it differ from traditional password authentication?**  
**Ans:** Secure Remote Password (SRP-6a, RFC 2945 / RFC 5054) is an Augmented Password-Authenticated Key Exchange (aPAKE) protocol. Unlike traditional authentication where the client sends the plaintext password to the server over TLS to compare against a stored hash, SRP-6a keeps the password on the client, stores only a modular verifier $v = g^x \bmod N$ on the server, and establishes a shared session key via mutual proof.

**Q2. Is SRP-6a strictly a Zero-Knowledge Proof (ZKP)? Explain carefully.**  
**Ans:** Formally, SRP-6a is an **Augmented PAKE (aPAKE)**, not an unconditional zero-knowledge proof for low-entropy passwords. Over the wire, it exhibits zero-knowledge-like behavior because neither $P$ nor $x$ is revealed to eavesdroppers. However, because user passwords come from low-entropy dictionaries, an attacker who compromises the server's verifier $(s, v)$ can test candidate passwords offline by computing $v' = g^{x'} \bmod N$. In a strict ZKP with a high-entropy witness, even offline guessing is infeasible.

**Q3. What makes SRP-6a an *augmented* PAKE rather than a *balanced* PAKE (like EKE)?**  
**Ans:** In a balanced PAKE (e.g., Bellovin–Merritt EKE), both client and server store the same shared secret (password equivalent). In an augmented PAKE like SRP-6a, the client holds the password $P$, whereas the server stores only a one-way transformed verifier $v = g^x \bmod N$, preventing immediate impersonation if the database is leaked.

**Q4. Why did you choose the RFC 5054 2048-bit safe prime group instead of 1024-bit?**  
**Ans:** 1024-bit modular discrete logarithm groups fall near modern precomputation/NFS attack thresholds (~80-bit security). The RFC 5054 Appendix A.3 2048-bit safe prime provides roughly 112-bit security strength aligned with modern cryptographic recommendations.

**Q5. Why did you upgrade the hash function from RFC 5054's SHA-1 to SHA-256?**  
**Ans:** SHA-1 is deprecated due to collision attacks (SHAttered). Using NIST FIPS 180-4 SHA-256 eliminates SHA-1 collision risks and directly yields a 256-bit digest suitable for $M_1, M_2$, and `HKDF-SHA256` key derivation.

**Q6. What is the role of the multiplier $k = H(N \parallel PAD(g))$ in SRP-6a?**  
**Ans:** In earlier SRP-3, $k$ was fixed to `1` (or `g^b + v` in SRP-3), which allowed an active attacker to launch a 2-for-1 guessing attack per protocol run when $k$ was omitted. SRP-6 introduced $k = 3$, and SRP-6a defines $k = H(N \parallel PAD(g))$ to bind the group parameters and defeat two-for-one password guessing attacks.

**Q7. Why does SRP-6a use fixed-width `PAD()` before hashing integers?**  
**Ans:** `PAD()` left-pads integers to the byte length of $N$ (`N_LEN = 256` bytes). Without fixed-width padding, concatenating variable-length integers `A || B` could create boundary ambiguities where two different `(A, B)` pairs serialize to the same byte stream, enabling hash-collision or canonicalization bugs.

**Q8. Why is `HKDF-SHA256` used to derive the AES-GCM key instead of using $K$ directly?**  
**Ans:** Because $K = H(PAD(S))$ is already used inside the authentication evidence $M_1$ and $M_2$. Using `HKDF-SHA256(ikm=K, salt=s, info=b"srp6a-aes-gcm-256")` provides cryptographic domain separation between the authentication proof key and the AEAD encryption key.

**Q9. How does `compute_x` derive the private exponent $x$?**  
**Ans:** Following RFC 5054 Section 2.6, `compute_x` calculates $x = H(s \parallel H(I \parallel \text{":"} \parallel P))$. Binding the username $I$ inside the inner hash prevents cross-user verifier transplantation even if two users share the same password.

**Q10. Why do you validate that usernames cannot contain `:`?**  
**Ans:** Because the inner hash formats `f"{username}:{password}"`. If usernames could contain `:`, `"alice:pass"` + `"word"` and `"alice"` + `"pass:word"` would hash identically. Our `USERNAME_PATTERN` (`^[A-Za-z0-9_.\-@]{1,64}$`) eliminates this delimiter collision.

**Q11. Why does $M_1$ include $(H(PAD(N)) \oplus H(PAD(g)))$ and $H(I)$?**  
**Ans:** Following RFC 2945, XORing $H(PAD(N))$ and $H(PAD(g))$ binds the group modulus and generator into the proof (preventing parameter downgrade attacks), and hashing $I$ into a fixed 32-byte digest avoids variable-length `username || salt` concatenation ambiguity.

**Q12. What is the purpose of the scrambling parameter $u = H(PAD(A) \parallel PAD(B))$?**  
**Ans:** $u$ cryptographically couples both parties' ephemeral public keys ($A$ and $B$) into the exponent $a + u x$ and base $A \cdot v^u$. Neither side can predict $u$ before both $A$ and $B$ are committed, preventing chosen-key manipulation and detecting any MitM modification of $A$ or $B$.

**Q13. Why must salts be at least 128 bits (`16` bytes) and generated with `secrets.token_bytes`?**  
**Ans:** `secrets` uses the OS CSPRNG (`/dev/urandom` / `BCryptGenRandom`), ensuring unpredictability. A 128-bit unique per-user salt prevents precomputed rainbow tables and ensures two users with identical passwords produce completely distinct verifiers $v$.

**Q14. Does this project claim NIST FIPS 140-3 certification?**  
**Ans:** No. It references standard specifications (RFC 2945, RFC 5054, FIPS 180-4 SHA-256, RFC 5869 HKDF) and uses the Python `cryptography` library, without claiming formal NIST/FIPS certification or Universal Composability (UC) proof.

**Q15. How did you verify RFC 5054 mathematical compliance independently?**  
**Ans:** We parameterized `SRPGroup` in `srp_params.py` and executed the official **RFC 5054 Appendix B** test vector (`I="alice"`, `P="password123"`, 1024-bit group, SHA-1) in `test_srp.py`, confirming exact equality for `k, x, v, A, B, u`, and `<premaster secret>`.

---

## Part B: Mathematics & Finite-Field Proofs (Q16–Q26)

**Q16. What is a safe prime, and how did you verify $N$ is one?**  
**Ans:** A safe prime has the form $N = 2q + 1$, where both $N$ and the Sophie Germain prime $q = (N-1)/2$ are prime. In `test_srp.py`, we ran Miller-Rabin primality tests on both $N$ (`2048` bits) and $q$ (`2047` bits) and verified both pass.

**Q17. How did you prove mathematically that $g = 2$ is a primitive root modulo $N$?**  
**Ans:** Since $N - 1 = 2q$ where $q$ is prime, the multiplicative group $\mathbb{Z}_N^*$ has order $2q$, whose only proper divisors are $1, 2, q$. We verified `pow(2, 2, N) != 1` and `pow(2, q, N) == N - 1` (so `pow(2, q, N) != 1`), proving $\text{ord}_N(2) = 2q$.

**Q18. Derive why $S_{\text{client}} \equiv S_{\text{server}} \pmod N$.**  
**Ans:**
- Client computes $B - k \cdot g^x \equiv (k \cdot v + g^b) - k \cdot g^x \equiv g^b \pmod N$ because $v = g^x \bmod N$. Raising to $a + u x$ gives $S_{\text{client}} \equiv g^{b(a + u x)} \pmod N$.
- Server computes $A \cdot v^u \equiv g^a \cdot (g^x)^u \equiv g^{a + u x} \pmod N$. Raising to $b$ gives $S_{\text{server}} \equiv g^{(a + u x)b} \equiv g^{b(a + u x)} \pmod N$.
Thus $S_{\text{client}} \equiv S_{\text{server}} \pmod N$.

**Q19. Why does the client subtract $k \cdot g^x$ when computing $S_{\text{client}}$?**  
**Ans:** Because the server masked $g^b$ by adding $k \cdot v \pmod N$ when constructing $B = (k \cdot v + g^b) \bmod N$. Only a client who knows $x$ (derived from $P$) can compute $k \cdot g^x$ and unmask $g^b$.

**Q20. Why is finding $x$ from $v = g^x \bmod N$ considered hard?**  
**Ans:** Recovering $x$ given $(g, v, N)$ is the **Discrete Logarithm Problem (DLP)** in $\mathbb{Z}_N^*$. For a 2048-bit safe prime, the best known general algorithm (Number Field Sieve) requires sub-exponential work around $2^{112}$ operations, making direct algebraic inversion infeasible.

**Q21. Why are ephemeral private exponents $a$ and $b$ chosen as 256-bit integers (`secrets.randbits(256) | (1 << 255)`) instead of 2048-bit integers?**  
**Ans:** RFC 5054 Section 2.5.1 recommends at least 256-bit ephemeral exponents. A 256-bit exponent provides 128-bit security against Pollard's rho / Baby-Step Giant-Step discrete log attacks while reducing modular exponentiation cost by ~8x compared to 2048-bit exponents. Setting bit 255 guarantees $a, b \ge 2^{255}$.

**Q22. Why must $A \equiv 0 \pmod N$ and $B \equiv 0 \pmod N$ be rejected?**  
**Ans:** If an attacker injects $A = 0$ or a multiple of $N$, then $(A \cdot v^u)^b \bmod N = 0$, forcing the shared secret $S = 0$ regardless of the password! Rejecting $0 < A, B < N$ and $A, B \bmod N \neq 0$ prevents trivial zero-secret attacks.

**Q23. What happens if a malicious server sends $B = k \cdot g^x \bmod N$?**  
**Ans:** Even though $0 < B < N$, the client's base $(B - k \cdot g^x) \bmod N$ becomes $0$, forcing $S_{\text{client}} = 0$. `SRPClient.process_challenge` explicitly checks `if base == 0:` and `if self.S <= 1:` and aborts immediately.

**Q24. Why must $u = 0$ be rejected?**  
**Ans:** If $u = H(PAD(A) \parallel PAD(B)) = 0$, the password exponent $x$ vanishes from $a + u x = a$ and $A \cdot v^u = A$, degenerating the protocol into unauthenticated Diffie-Hellman where no password knowledge is proved! Both client and server explicitly abort if `u == 0`.

**Q25. What is the bit length of $v$ and $S$ in your experiments?**  
**Ans:** Because $N$ is a 2048-bit modulus, $v$ and $S$ are uniformly distributed in $[2, N-1]$, typically spanning 2044–2048 bits (`2046`–`2047` bits observed in `run_experiments_and_output.py`), left-padded to `256` bytes (`N_LEN`) before hashing.

**Q26. How many modular exponentiations occur during one full SRP-6a handshake?**  
**Ans:** Five total: client computes $A = g^a \bmod N$, $g^x \bmod N$, and $S_c = (B - k g^x)^{a+ux} \bmod N$ (3 exponentiations); server computes $g^b \bmod N$ and $(A v^u)^b \bmod N$ (2 exponentiations, using precomputed $v$). Note $v^u \bmod N$ can be merged or computed cleanly as `pow(v, u, N)` + `pow(base, b, N)`.

---

## Part C: Cybersecurity, Threats & Attack Defenses (Q27–Q40)

**Q27. What happens if an attacker dumps the SQLite database and steals `(salt, verifier v)`?**  
**Ans:** The attacker **cannot** log in directly by submitting $v$ (verified in Scenario 01: `REJECTED (Access Denied)`), because computing $S$ and $M_1$ requires knowing $x$. However, they **can** perform an offline dictionary attack by guessing $P'$, computing $v' = g^{x'} \bmod N$, and comparing $v' == v$.

**Q28. Did your offline dictionary experiment crack a weak password? How fast was it?**  
**Ans:** Yes. In Scenario 02, `bob_weak` with password `"password"` was cracked offline in **1 guess (`2.046 ms` in `run_attack_tests.py`, `~488.9 guesses/sec` in single-threaded Python)**, while `alice_crypto`'s strong passphrase resisted 46 wordlist entries at `2.086 ms/guess`. This proves SRP-6a does not protect weak passwords against offline dictionary attacks upon DB compromise.

**Q29. How can offline dictionary attacks on stolen SRP verifiers be further mitigated?**  
**Ans:** By enforcing high-entropy password policies (as flagged by the registration strength indicator) and/or stretching the password with a memory-hard KDF (`Argon2id` or `scrypt`) client-side before computing $x = H(s \parallel \text{KDF}(I, P))$.

**Q30. How does SRP-6a defend against Man-in-the-Middle (MitM) key tampering?**  
**Ans:** In Scenario 04, altering $A \to (A + 1337) \bmod N$ changes $u = H(PAD(A) \parallel PAD(B))$ on the server relative to the client, producing completely different $S_c \neq S_s$ and $K_c \neq K_s$. Server verification of $M_1$ fails immediately before any session token or message is issued.

**Q31. How does SRP-6a prevent Replay Attacks?**  
**Ans:** Every session uses fresh random 256-bit scalars $a$ and $b$. Replaying a captured `(A1, M1)` to a new session fails because the server generates a new $B_2 \neq B_1$, changing $u_2$ and invalidating $M_1$. Additionally, `SRPServerSession` enforces a strict state machine so `verify_client_evidence` cannot be called twice on the same session object (Scenario 03).

**Q32. How does mutual authentication prevent Phishing / Rogue Server attacks?**  
**Ans:** Traditional forms send passwords to any server first. In SRP-6a, the client requires server proof $M_2 = H(PAD(A) \parallel M_1 \parallel K)$ *before* setting `authenticated = True`. A phishing server lacking $v$ cannot compute $S$ or $M_2$; `verify_server_evidence` raises `PermissionError` and aborts (Scenario 05).

**Q33. How did you fix duplicate-username account takeover?**  
**Ans:** The initial implementation used `INSERT ... ON CONFLICT DO UPDATE`, allowing an attacker to overwrite an existing user's verifier! We removed `ON CONFLICT DO UPDATE` so `SRPDatabase.register_user` relies on `UNIQUE` and returns `False` on `sqlite3.IntegrityError`, preserving the original verifier.

**Q34. How do you prevent Username Enumeration during login?**  
**Ans:** Previously, `handle_client_init` raised `KeyError("User not found")`. Now, for unknown usernames, `SRPDatabase.generate_dummy_user_record` generates deterministic HMAC-SHA256 `(salt, dummy_v)` using a server-side secret, issues a realistic `(s, B)` challenge, and returns the exact same generic rejection at `verify_client_evidence` as a wrong password (Scenario 08).

**Q35. How is online brute-force guessing mitigated?**  
**Ans:** `RateLimiter` maintains a thread-safe sliding window (default `max_attempts = 5`, `window_seconds = 60.0`). On the 6th login attempt within 60 seconds, `check_allowed` raises `RateLimitExceededError` before any challenge is issued (Scenario 12). Successful login clears the failure queue.

**Q36. Why is constant-time comparison (`secrets.compare_digest`) essential for $M_1$ and $M_2$?**  
**Ans:** Standard byte-by-byte equality (`==`) short-circuits on the first mismatched byte, leaking timing side-channel information. `secrets.compare_digest` executes in constant time regardless of where a mismatch occurs.

**Q37. What happens to sensitive temporary secrets after authentication?**  
**Ans:** `cleanup_ephemeral_state()` scrubs `a = 0, S = 0, password = ""` on the client and `b = 0, v = 0, S = 0` on the server immediately upon verification (and `_abort_handshake()` scrubs all keys on failure), minimizing memory exposure.

**Q38. Why is nonce reuse catastrophic in AES-GCM, and how does AegisSRP prevent it?**  
**Ans:** Reusing a 96-bit nonce under the same AES-GCM key leaks the XOR of two plaintexts ($C_1 \oplus C_2 = P_1 \oplus P_2$) and allows algebraic recovery of the GHASH key $H_{gcm}$ to forge authentication tags. AegisSRP generates 96-bit random nonces (`secrets.token_bytes(12)`), tracks sent nonces in `_used_nonces`, and tracks received nonces in `_seen_peer_nonces` to reject any replayed/reused nonce (`ValueError`).

**Q39. What is Associated Authenticated Data (AAD) in AES-GCM, and how do you use it?**  
**Ans:** AAD is unencrypted metadata whose integrity and authenticity are protected by the GCM authentication tag. AegisSRP binds the authenticated `username` (or explicit context) into AAD so a ciphertext encrypted under one identity/context cannot be replayed under another (`InvalidTag`).

**Q40. How do you prevent SQL injection in the database layer?**  
**Ans:** All SQLite queries in `SRPDatabase` use `?` parameterized bindings (`VALUES (?, ?, ?)`, `WHERE username = ?`). Tested with `' OR '1'='1` in `test_database_integrity_and_sql_injection_safety`.

---

## Part D: Networking, Transport & Session Management (Q41–Q48)

**Q41. How many network round trips (RTTs) does SRP-6a authentication require?**  
**Ans:** Two round trips (2-RTT): Round 1 sends `(I, A)` and receives `(s, B)`; Round 2 sends `M1` and receives `(M2, token)`.

**Q42. Why is TLS 1.3 still required in production even though SRP-6a never sends passwords?**  
**Ans:** Although $P$ is hidden, an unencrypted SRP-6a handshake exposes `username`, `salt`, and ephemeral sizes on the wire, and session tokens/cookies or application metadata could be inspected or stripped by an active attacker. Running SRP-6a inside TLS 1.3 provides defense-in-depth.

**Q43. How are session tokens generated and stored on the server?**  
**Ans:** `SessionManager.create_session` generates a 256-bit CSPRNG token via `secrets.token_urlsafe(32)` and stores only its SHA-256 digest (`_hash_token(token)`) mapped to a `SessionRecord(username, aes_key, created_at, expires_at)`—so even a server memory/session-store read does not expose raw bearer tokens.

**Q44. How are session expiration and logout enforced?**  
**Ans:** `SessionManager.validate_session(token)` checks existence, `not revoked`, and `time.time() <= expires_at` on every rerun and every protected AEAD route (`decrypt_protected_message`, `encrypt_protected_message`). Expired or logged-out sessions raise `InvalidSessionError` and scrub `aes_key`.

**Q45. Can an attacker bypass authentication by directly calling messaging or admin functions?**  
**Ans:** No. Protected messaging routes require a valid token checked by `SessionManager.validate_session(token)`, and `app.py` validates `active_session` on every script rerun before rendering Dashboard, Secure Messaging, or Security Center.

**Q46. What happens if `auth` succeeds on the server, the server creates a token, and then the client rejects $M_2$ (rogue server)?**  
**Ans:** In `app.py`, if `client.verify_server_evidence(M2)` raises `PermissionError`, the exception handler immediately calls `session_manager.revoke_session(token)` and logs `ROGUE_SERVER_ABORT`, ensuring no orphaned session remains active.

**Q47. What is the difference between local CPU handshake latency and real-world network authentication latency?**  
**Ans:** Local CPU latency (`18.01 ms` uncontested) measures only client + server cryptographic math in-process. Real-world deployment latency equals `CPU math + 2 × TCP/TLS network RTT + database I/O`.

**Q48. What limits the current `SessionManager` and `RateLimiter` in a multi-server cloud deployment?**  
**Ans:** They are stored in single-process Python memory (`@st.cache_resource`). Scaling across multiple container replicas would require moving session digests, seen-nonce sets, and rate-limit sliding windows to a shared low-latency store such as Redis.

---

## Part E: Implementation & Software Architecture (Q49–Q57)

**Q49. Explain the role of each Python module in the repository.**  
**Ans:** `srp_params.py` (RFC 5054 parameters, `PAD()`, `SRPGroup`, hashes, HKDF), `srp_client.py` (client state machine & AEAD), `srp_server.py` (SQLite DB, `RateLimiter`, `SessionManager`, `SRPServerSession`), `attack_simulator.py` (12 attack scenarios), `benchmark.py` (40-trial profiler), `ui_styles.py` (dark-navy SaaS theme), `app.py` (Streamlit 6-workspace UI), `test_srp.py` (17 tests).

**Q50. Why did you redesign `app.py` with `Authentication Portal`, `Dashboard`, `Secure Messaging`, `Security Center`, `Research & Evaluation`, and `Admin Console`?**  
**Ans:** The initial interface looked like a static research documentation website. Separating operational user workflows (Auth $\rightarrow$ Dashboard $\rightarrow$ Messaging $\rightarrow$ Security Center) from evaluator/research tools (Research & Evaluation, Admin Console) delivers a realistic cybersecurity SaaS user experience while preserving all academic features.

**Q51. How did you handle Streamlit widget state & dark-mode consistency?**  
**Ans:** We combined `.streamlit/config.toml` (`base = "dark"`, `#060B16` background) for native dark rendering of `st.dataframe`, `st.code`, and selectboxes with `ui_styles.py` custom CSS cards, KPI tiles, and HTML-escaped message cards (`html.escape` prevents XSS in user-supplied plaintexts).

**Q52. Describe a real bug caught during live browser QA and how you fixed it.**  
**Ans:** Clicking `Tamper Ciphertext Bit (Verify InvalidTag)` in Secure Messaging originally raised `ValueError` instead of `InvalidTag` because it reused the last message's already-seen nonce, triggering the nonce-reuse check before GCM tag verification. We fixed it by encrypting a fresh probe with an unseen 96-bit nonce before flipping a ciphertext bit, and added an exact `"REJECTED (InvalidTag)"` regression assertion in `test_srp.py`.

**Q53. How is thread safety ensured under concurrent logins and DB access?**  
**Ans:** `SRPDatabase`, `RateLimiter`, `SessionManager`, and `AuditEventLog` each guard shared state with `threading.RLock()`. Verified via `test_concurrent_authentications` using a 6-worker `ThreadPoolExecutor`.

**Q54. Why do `SRPDatabase` and `AuditEventLog` never write passwords or session keys to logs?**  
**Ans:** Server logging (`logging.getLogger("srp6a.server")`) and `AuditEventLog` record only sanitized event types, usernames, latencies, and truncated SHA-256 session IDs (`h[:12]...`), preventing credential leakage via log aggregation.

**Q55. How is `srp_params.SRPGroup` designed to support multiple groups?**  
**Ans:** `SRPGroup(modulus, generator, hash_factory)` encapsulates `N`, `g`, `N_LEN`, and `k` for any safe-prime group and hash function, which allowed us to validate our exact math formulas against the 1024-bit SHA-1 RFC 5054 Appendix B vector without altering the 2048-bit SHA-256 runtime group.

**Q56. How does `SessionManager` handle clock-based session expiration?**  
**Ans:** `create_session` records `expires_at = time.time() + ttl`. On `validate_session` or `get_active_sessions_summary`, if `time.time() > record.expires_at`, the record is marked `revoked = True`, `aes_key` is cleared to `b""`, the entry is popped, and `InvalidSessionError` is raised.

**Q57. How does `app.py` ensure the Admin Console doesn't leak sensitive secrets?**  
**Ans:** `SRPDatabase.dump_database()` contains only `id, username, salt_hex, verifier_hex, created_at`. `app.py` truncates `verifier_hex` by default (with opt-in toggle only for the *public* verifier), and `SessionManager.get_active_sessions_summary()` returns only SHA-256 token prefixes—never raw tokens, `aes_key`, `a`, `b`, `S`, or passwords.

---

## Part F: Testing, Benchmarks & Honest Research Findings (Q58–Q65)

**Q58. What automated tests exist in `test_srp.py`, and what were the results?**  
**Ans:** `test_srp.py` contains **17 comprehensive tests** covering 2048-bit primality/generator checks, RFC 5054 Appendix B vectors, registration/duplicate rejection, invalid usernames/passwords, generic failure/anti-enumeration, invalid/subgroup `A`/`B`, `M1`/`M2` tampering, AES-GCM tamper/AAD/nonce-reuse/64KB/empty messages, TTL expiry/logout, rate limiting, SQL injection & disk persistence, 6-thread concurrency, all 12 attack scenarios, and full `AppTest` UI workflows. Result: **17/17 OK (`8.523s` local, `8.749s` fresh-clone `.venv`)**.

**Q59. What were your 40-trial local CPU benchmark results?**  
**Ans:** In `results_summary.json` (uncontested CPU): SRP-6a full 2-RTT protocol math averaged **`18.01 ms`** (median `17.69 ms`, stdev `1.43 ms`, P95 `20.30 ms`), split into `10.06 ms` client, `7.95 ms` server, and `2.11 ms` registration. Baselines: `PBKDF2 (100k)` `29.75 ms`, `scrypt (N=16384)` `35.66 ms`, `Local HMAC Check` `0.0045 ms`, `HTTP Basic` `0.0030 ms`. `AES-GCM-256` averaged `0.0285 ms` encrypt and `0.0180 ms` decrypt.

**Q60. Why does your measured SRP-6a latency (`18.01 ms`–`26.82 ms`) differ from the synopsis estimate (`11.8 ms`)?**  
**Ans:** The `11.8 ms` figure in the initial synopsis reflects native C/OpenSSL/GMP modular exponentiation (or precomputed client $A$). Pure-Python 3.11 `pow()` executes five 2048-bit modular exponentiations in software without native GMP acceleration, yielding `18.01 ms` on uncontested CPU and `~26.8 ms` under concurrent browser load. Even so, it remains ~2x faster than `scrypt (N=16384)`.

**Q61. Why did you remove the `time.sleep(0.015)` OAuth simulation from `benchmark.py`?**  
**Ans:** Using `time.sleep` to represent OAuth 2.0 network latency was artificial and misleading. We replaced it with a genuine CPU-only `Local HMAC Token Check` (`0.0045 ms`) and explicitly labeled `measurement_scope` to distinguish local CPU cost from real-world OAuth IdP redirect RTT.

**Q62. Which major claims from the initial dissertation synopsis had to be corrected after the security audit?**  
**Ans:** Three key claims: (1) `"100% breach-immune / zero offline dictionary attack"` $\rightarrow$ corrected to acknowledge offline dictionary testing is possible on leaked `(s, v)` for weak passwords; (2) calling SRP-6a a strict `"Zero-Knowledge Proof"` $\rightarrow$ clarified as **Augmented PAKE (aPAKE)**; (3) `"sub-15ms (11.8 ms)"` latency $\rightarrow$ reported empirical pure-Python `18.01 ms`–`26.82 ms` local CPU measurements honestly.

**Q63. How did you verify that the project works independently outside your development environment?**  
**Ans:** We performed fresh-clone verification: `git clone` of `1576c7b` into a clean directory, created a brand-new `.venv`, ran `pip install -r requirements.txt`, executed all 17 tests (`8.749s OK`), and probed a live Streamlit instance on port `8502` (`HTTP 200`).

**Q64. What are the main known limitations of the current system?**  
**Ans:** (1) Weak passwords remain crackable offline if `(s, v)` is stolen (~2.05 ms/guess in Python, faster on GPUs); (2) production requires TLS 1.3 transport; (3) pure-Python BigInt math is slower than C/GMP; (4) `RateLimiter` and `SessionManager` are single-process in-memory; (5) wide `st.dataframe` tables require horizontal scrolling at `1440x900`.

**Q65. What future enhancements would you propose as next steps?**  
**Ans:** Integrating client-side `Argon2id` stretching prior to $x$ derivation to harden weak passwords against GPU dictionary attacks, accelerating 2048-bit `pow()` with C/GMP (`gmpy2`) or OpenSSL bindings, backing `SessionManager` and `RateLimiter` with Redis for horizontal scaling, and adding WebAuthn/FIDO2 passkey fallback.
