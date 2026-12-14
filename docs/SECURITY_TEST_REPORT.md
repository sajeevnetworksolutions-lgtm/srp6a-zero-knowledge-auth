# Security Test Report — AegisSRP (SRP-6a & AEAD Validation)

**Scope:** Protocol mathematics, input/parameter validation, authentication security, database/session hardening, AEAD integrity, and 12 adversarial attack scenarios.

---

## 1. Cryptographic & Application Security Controls Verified

| Test ID | Security Control Tested | Procedure | Expected Result | Actual Result | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **SEC-01** | RFC 5054 Safe Prime & Generator | Miller-Rabin primality on `N` and `q = (N-1)//2`; check `pow(2,2,N)!=1`, `pow(2,q,N)==N-1`. | `N` is 2048-bit safe prime; `g=2` is full-order primitive root. | Verified `True` for all checks. | **PASS** | `test_rfc5054_2048bit_safe_prime_and_appendix_b_vector` |
| **SEC-02** | Out-of-Range & Subgroup Rejection | Injected `A in {0, -1, -5, N, N+1, 2N, str}` and `B in {0, -10, N, N+10, k*g^x mod N}`. | All rejected immediately with `ValueError` / `TypeError`. | All rejected; `S=0` degenerate secret prevented. | **PASS** | Scenarios 6 & 7, `test_invalid_public_values_rejected` |
| **SEC-03** | Mutual Proof (`M1` & `M2`) & Constant-Time | Bit-flipped `M1` sent to server; bit-flipped `M2` sent to client. | Server rejects bad `M1`; client raises `PermissionError` on bad `M2`. | Both aborted cleanly; `secrets.compare_digest` used. | **PASS** | `test_m1_and_m2_verification`, Scenario 5 |
| **SEC-04** | Ephemeral State Scrubbing | Inspected `client.a, client.S, client.password` and `server.b, server.v, server.S` post-handshake. | All temporary handshake secrets scrubbed (`0` / `""`). | All verified `0` / `""` after handshake & on abort. | **PASS** | `test_successful_registration_and_authentication` |
| **SEC-05** | Anti-User Enumeration | Compared server response on wrong password vs. nonexistent username. | Both issue challenge and return identical `(False, b"", None)`. | Generic rejection returned; no username leak. | **PASS** | Scenario 8, `test_wrong_password_and_unknown_user_generic_failure` |
| **SEC-06** | Duplicate Account Overwrite Protection | Attempted re-registering existing username with attacker password. | Rejected (`False`); original salt & verifier intact. | Blocked with `IntegrityError -> False`. | **PASS** | `test_duplicate_registration_rejected` |
| **SEC-07** | SQL Injection & Plaintext Absence | Queried `alice_crypto' OR '1'='1` and inspected SQLite `users` dump. | Parameterized query returns `None`; no plaintext password in DB. | Returned `None`; DB holds only `(salt_hex, verifier_hex)`. | **PASS** | `test_database_integrity_and_sql_injection_safety` |
| **SEC-08** | Brute-Force Rate Limiting | Executed 6 consecutive failed logins against `RateLimiter(5, 60s)`. | 6th attempt blocked with `RateLimitExceededError`. | Locked after 5 failures; 6th blocked even with valid password. | **PASS** | Scenario 12, `test_rate_limiting_blocks_brute_force` |
| **SEC-09** | Session Token Unpredictability, TTL & Logout | Tested manipulated token, 0.1s TTL expiry, and post-logout access. | All raise `InvalidSessionError`; tokens stored as SHA-256 digests. | All blocked cleanly; raw token never exposed in summaries. | **PASS** | Scenario 9, `test_replay_expired_session_and_logout_enforcement` |
| **SEC-10** | AES-GCM-256 Tag, AAD & Nonce Reuse | Flipped ciphertext bit, altered AAD context, and replayed seen 96-bit nonce. | Bit-flip & AAD mismatch raise `InvalidTag`; nonce reuse raises `ValueError`. | Verified both in unit tests and live browser UI. | **PASS** | `test_aes_gcm_encryption_tampering_and_nonce_reuse`, Scenarios 10 & 11 |

---

## 2. 12-Scenario Attack Simulation Results (`python run_attack_tests.py`)

| ID | Attack Scenario | Actual Result | Evidence | Status |
| :---: | :--- | :--- | :--- | :---: |
| **01** | Stolen Verifier Impersonation | `REJECTED (Access Denied)` | `server_accepted=False, token=None` | **PASS** |
| **02** | Offline Dictionary Guessing (Weak vs. Strong) | Weak (`"password"`): `CRACKED in 1 guesses (2.046 ms/guess)`; Strong: `0/46` (`2.086 ms/guess`) | Weak `rate=488.9 guesses/s`; Strong `cracked=False, attempts=46` | **PASS** |
| **03** | Packet Replay Attack | `REPLAY REJECTED` | `session1_ok=True, B1==B2:False, replay_session2_ok=False, same_session_blocked=True` | **PASS** |
| **04** | Active Man-in-the-Middle Modification | `TAMPERING DETECTED & ABORTED` | `server_verified_M1=False, token=None` | **PASS** |
| **05** | Rogue / Phishing Server Impersonation | `PHISHING SERVER DETECTED & CLIENT ABORTED` | `phishing_detected=True, client_authenticated=False` | **PASS** |
| **06** | Invalid Public Parameter Injection | `ALL OUT-OF-RANGE PARAMETERS REJECTED` | `rejected_A=[True]*4, rejected_B=[True]*4` | **PASS** |
| **07** | Small-Subgroup & Degenerate Group Element Attack | `ALL SMALL-SUBGROUP ELEMENTS REJECTED` | `server_rejects=[True]*3, client_rejects=[True]*3` | **PASS** |
| **08** | Incorrect-Password & Anti-Enumeration Check | `REJECTED WITH GENERIC FAILURE` | `wrong_pw_ok=False, unknown_user_ok=False, anti_enum_challenge_issued=True` | **PASS** |
| **09** | Session Token Manipulation & Expiration Bypass | `TAMPERED & EXPIRED TOKENS REJECTED` | `tampered_rejected=True, expired_rejected=True` | **PASS** |
| **10** | AES-GCM-256 Ciphertext Tampering | `TAMPERED CIPHERTEXT REJECTED (InvalidTag)` | `invalid_tag_raised=True` | **PASS** |
| **11** | AES-GCM Nonce Reuse / Message Replay Detection | `NONCE REUSE DETECTED & REJECTED` | `first_decrypt_ok=True, second_reuse_rejected=True` | **PASS** |
| **12** | Online Authentication Brute-Force Attempts | `RATE LIMIT TRIGGERED AFTER 5 FAILURES` | `failures_before_lockout=5, sixth_attempt_blocked=True` | **PASS** |

### Honest Assessment of Offline Dictionary Attacks on Stolen Verifiers
SRP-6a **does not** prevent offline dictionary attacks when `(salt, verifier)` is stolen from the server database. As demonstrated in Scenario 02, a weak password (`"password"`) was cracked in **1 guess (`2.046 ms`)**. SRP-6a forces an attacker to compute a 2048-bit modular exponentiation $v' = g^{x'} \bmod N$ per guess (~`2.05 ms/guess` in single-threaded Python, faster in native C/GPU implementations) and blocks precomputed rainbow tables via unique 128-bit salts, but strong passwords or memory-hard KDF stretching (e.g., Argon2id) remain essential.
