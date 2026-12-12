# Security Audit & 12-Scenario Attack Simulation Report

## 1. Application & Cryptographic Security Audit Summary

| Audit Control Area | Previous State | Remediated State | Verification Method |
| :--- | :--- | :--- | :--- |
| **RFC 5054 Group & Primitives** | 2048-bit prime modulus & `g=2` | Verified $N, q$ primality, $\text{ord}_N(2) = 2q$, fixed 256-byte `PAD()`, and validated math engine against RFC 5054 Appendix B official vector | `test_rfc5054_2048bit_safe_prime_and_appendix_b_vector` |
| **Public Parameter Validation** | Checked `A % N == 0` only | Enforced `isinstance(int)` and `0 < A, B < N`, `A, B % N != 0`, non-zero base `(B - k*g^x) % N != 0`, `S > 1` | Scenarios 6 & 7, `test_invalid_public_values_rejected` |
| **Constant-Time Verification** | `secrets.compare_digest` for `M1`/`M2` | Retained `secrets.compare_digest` for `M1`, `M2`, and benchmark checks; fixed-length 32-byte checks | `test_m1_and_m2_verification` |
| **Duplicate Account Protection** | `ON CONFLICT DO UPDATE` overwrote accounts | Strictly rejects duplicate usernames (`IntegrityError` -> `False`) | `test_duplicate_registration_rejected` |
| **Anti-User Enumeration** | Raised `KeyError` revealing unknown username | Issues HMAC-derived deterministic dummy `(salt, B)` and returns identical generic failure | Scenario 8, `test_wrong_password_and_unknown_user_generic_failure` |
| **Brute-Force Rate Limiting** | None | `RateLimiter` sliding window (default 5 failures / 60s -> `RateLimitExceededError`) | Scenario 12, `test_rate_limiting_blocks_brute_force` |
| **Session Security & Route Guard** | Unstored hex token, no TTL, no logout | `SessionManager` storing SHA-256 token digests, explicit TTL expiration, `logout()` revocation, and enforced route gating | Scenario 9, `test_replay_expired_session_and_logout_enforcement` |
| **Ephemeral Secret Scrubbing** | Temporary `a, b, S, v, password` lingered in memory | Automatically scrubbed (`0` / `""`) upon handshake completion or abort | `test_successful_registration_and_authentication` |
| **AEAD Key & Nonce Safety** | Raw `K` used directly; no nonce tracking | `HKDF-SHA256` key derivation, AAD identity binding, 96-bit unique nonces, and seen-nonce replay rejection | Scenarios 10 & 11, `test_aes_gcm_encryption_tampering_and_nonce_reuse` |
| **SQL Injection & Secret Logging** | Parameterized SQL; print statements in test runners | Verified parameterized SQL across all queries; server logger records only non-secret event metadata | `test_database_integrity_and_sql_injection_safety` |

---

## 2. 12-Scenario Attack Simulation Results

Executed via `python run_attack_tests.py` and `python run_experiments_and_output.py` (archived in `attack_simulation_results.csv` and `results_summary.json`):

| ID | Attack Scenario | Attack Objective | Attack Execution | Expected Result | Actual Result | Evidence | Status |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| **01** | **Stolen Verifier Impersonation** | Authenticate directly using leaked `(s, v)` without `P`. | Sent ephemeral `A`, substituted `v` for `x` to forge `M1`. | Server rejects forged `M1`; no token issued. | `REJECTED (Access Denied)` | `server_accepted=False, token=None` | **PASS** |
| **02** | **Offline Dictionary Guessing** | Recover password offline from leaked `(s, v)`. | Computed candidate $v' = g^{x'} \bmod N$ against `weak_demo_user` (`"password"`) and `scholar_alice` (strong). | Weak password cracked offline; strong password resists wordlist at ~2.6–5.2 ms/guess. | Weak: `CRACKED in 1 guesses (4.88 ms/guess)`; Strong: `0/46` (`5.181 ms/guess`) | `cracked=True, attempts=1, rate=204.9 guesses/s` (weak); `cracked=False, attempts=46` (strong) | **PASS** |
| **03** | **Packet Replay Attack** | Reuse captured `(A1, M1)` in a new session or same session. | Completed Session 1; replayed `(A1, M1)` to Session 2 and re-called `verify_client_evidence` on Session 1. | Fresh `B2 != B1` invalidates `M1`; state machine blocks duplicate verify. | `REPLAY REJECTED` | `session1_ok=True, B1==B2:False, replay_session2_ok=False, same_session_blocked=True` | **PASS** |
| **04** | **Active MitM Modification** | Alter `A` on the wire to desynchronize/hijack session. | Forwarded `A_tampered = (A + 1337) mod N` to server. | Mismatched `u`, `S`, `K`; server rejects `M1`. | `TAMPERING DETECTED & ABORTED` | `server_verified_M1=False, token=None` | **PASS** |
| **05** | **Rogue / Phishing Server** | Fool client without possessing verifier `v`. | Fake server sent `(fake_salt, fake_B)` and random 32B `M2`. | Client rejects invalid `M2` with `PermissionError`. | `PHISHING SERVER DETECTED & CLIENT ABORTED` | `phishing_detected=True, client_authenticated=False` | **PASS** |
| **06** | **Invalid Public Parameter Injection** | Inject negative, `>= N`, or non-integer values for `A`, `B`. | Submitted `A` in `{-5, N+1, 2N+7, str}` and `B` in `{-1, N+10, 3N, str}`. | All out-of-range/malformed inputs raise `ValueError`/`TypeError`. | `ALL OUT-OF-RANGE PARAMETERS REJECTED` | `rejected_A=[True]*4, rejected_B=[True]*4` | **PASS** |
| **07** | **Small-Subgroup / Degenerate Element** | Force $S = 0$ via $A, B \equiv 0 \pmod N$ or $B = k g^x \bmod N$. | Injected `A` in `{0, N, 2N}` and `B` in `{0, N, k*g^x % N}`. | Both server and client abort immediately. | `ALL SMALL-SUBGROUP ELEMENTS REJECTED` | `server_rejects=[True]*3, client_rejects=[True]*3` | **PASS** |
| **08** | **Wrong Password & Anti-Enumeration** | Probe wrong password and nonexistent username. | Executed full handshakes for bad password and `nonexistent_user_xyz`. | Both fail identically with `(False, b'', None)`. | `REJECTED WITH GENERIC FAILURE` | `wrong_pw_ok=False, unknown_user_ok=False, anti_enum_challenge_issued=True` | **PASS** |
| **09** | **Session Token Manipulation & Expiry** | Access protected route with mutated or expired token. | Flipped last 4 chars of valid token; waited 0.15s past 0.1s TTL. | Both raise `InvalidSessionError`. | `TAMPERED & EXPIRED TOKENS REJECTED` | `tampered_rejected=True, expired_rejected=True` | **PASS** |
| **10** | **AES-GCM Ciphertext Tampering** | Modify encrypted ciphertext/tag in transit. | XOR-flipped byte 0 of ciphertext and submitted to server. | AEAD verification raises `InvalidTag`. | `TAMPERED CIPHERTEXT REJECTED (InvalidTag)` | `invalid_tag_raised=True` | **PASS** |
| **11** | **Nonce Reuse / Message Replay** | Replay valid `(nonce, ciphertext)` twice in same session. | Submitted identical encrypted payload twice to `decrypt_protected_message`. | First decrypts; second raises `ValueError`. | `NONCE REUSE DETECTED & REJECTED` | `first_decrypt_ok=True, second_reuse_rejected=True` | **PASS** |
| **12** | **Online Brute-Force Attempts** | Perform rapid consecutive wrong-password logins. | Executed 6 failed attempts against 5-attempt/60s `RateLimiter`. | 6th attempt blocked with `RateLimitExceededError`. | `RATE LIMIT TRIGGERED AFTER 5 FAILURES` | `failures_before_lockout=5, sixth_attempt_blocked=True` | **PASS** |
