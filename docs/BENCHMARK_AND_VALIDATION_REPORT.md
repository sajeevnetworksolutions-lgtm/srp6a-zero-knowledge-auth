# Empirical Benchmark & Automated Validation Report

## 1. Benchmark Methodology

- **Environment:** Python 3.11.2 (`cryptography 48.0.0`, `streamlit 1.65.0`, `pandas 2.2.2`), Windows 11.
- **Sample Size:** **40 valid trials** per authentication scheme (`AuthBenchmark(trials=40)`).
- **Clock Source:** `time.perf_counter()` converted to milliseconds.
- **Measurement Scope:** All measurements reflect **local in-process CPU execution time** and explicitly exclude TCP/TLS network round-trip times (RTT). Password-hash baselines (`PBKDF2-HMAC-SHA256`, `scrypt`) measure server-side hash verification CPU time only, whereas SRP-6a measures the **complete 2-RTT protocol cryptographic workload** (client + server phases). The HMAC token baseline measures local HMAC-SHA256 signature verification CPU time only and is explicitly not presented as a real-world OAuth 2.0 network measurement.

---

## 2. Comparative Benchmark Results (40 Trials)

Source: [`benchmark_results.csv`](../benchmark_results.csv) and [`results_summary.json`](../results_summary.json).

| Authentication Scheme | Measurement Scope | Mean (ms) | Median (ms) | Stdev (ms) | Min (ms) | Max (ms) | P95 (ms) | Mutual Auth |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **HTTP Basic (Base64 Plaintext Baseline)** | Local CPU Base64 + compare | 0.0059 | 0.0046 | 0.0053 | 0.0037 | 0.0362 | 0.0098 | NO |
| **Local HMAC Token Check (CPU Only, Non-Network)** | Local CPU HMAC-SHA256 only (Non-Network) | 0.0105 | 0.0098 | 0.0023 | 0.0081 | 0.0202 | 0.0135 | Partial |
| **Salted PBKDF2-HMAC-SHA256 (100k iter)** | Server CPU hash verify only | 82.15 | 75.19 | 16.33 | 66.41 | 126.00 | 112.75 | NO |
| **Memory-Hard Salted Hash (`scrypt N=16384`)** | Server CPU hash verify only | 98.88 | 90.37 | 16.74 | 82.70 | 155.20 | 129.19 | NO |
| **SRP-6a (RFC 5054 2048-bit + SHA-256)** | **Full 2-RTT protocol CPU (Client + Server)** | **43.47** | **41.90** | **5.68** | **34.02** | **59.16** | **51.46** | **YES ($M_1, M_2$)** |

### SRP-6a Component Latency Breakdown (40 Trials)

| Operation | Mean (ms) | Median (ms) | Stdev (ms) | Min (ms) | Max (ms) | P95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Registration (`generate_registration_bundle` + DB write)** | 5.7011 | 5.5207 | 0.8099 | 4.6735 | 8.3341 | 7.4405 |
| **Client Protocol Compute (Phases 1–3)** | 24.2862 | 23.4051 | 3.4573 | 19.0082 | 33.0114 | 29.5223 |
| **Server Protocol Compute (Phases 1–2)** | 19.1797 | 19.2013 | 2.4365 | 15.0036 | 26.1468 | 22.1809 |
| **Complete SRP-6a Handshake (Local CPU)** | 43.4715 | 41.8983 | 5.6816 | 34.0154 | 59.1649 | 51.4597 |
| **AES-GCM-256 Encryption (128B payload)** | 0.0499 | 0.0468 | 0.0169 | 0.0319 | 0.1350 | 0.0690 |
| **AES-GCM-256 Decryption (128B payload)** | 0.0429 | 0.0395 | 0.0195 | 0.0248 | 0.1351 | 0.0649 |

### Comparison Against Synopsis Estimates

- **Synopsis Estimate vs Measured SRP-6a:** The initial synopsis projected `11.8 ms` for SRP-6a. Our pure-Python 3.11 measurement in the committed snapshot averages **`43.47 ms`** (median `41.90 ms`, min `34.02 ms`; across repeated runs under lighter CPU load ~`28–43 ms`) because Python's `pow()` executes five 2048-bit modular exponentiations in pure software without native C/GMP/OpenSSL acceleration. Even at `43.47 ms`, full mutual SRP-6a handshake CPU time is ~2.27× faster than `scrypt (N=16384)` (`98.88 ms`) and ~1.89× faster than `PBKDF2 (100k)` (`82.15 ms`).
- **Synopsis Estimate vs Measured `scrypt`/bcrypt:** The synopsis cited `85.0 ms` (`bcrypt cost=12`); our memory-hard `scrypt (N=16384, r=8, p=1)` baseline measured `98.88 ms` mean (`129.19 ms` P95).
- **Synopsis OAuth Estimate:** The synopsis listed `340.0 ms` (representing external IdP network redirects). Rather than simulating network latency with `time.sleep`, our local suite reports only genuine CPU cost (`0.0105 ms` for HMAC verification) and keeps network latency separate.

---

## 3. Automated Testing & Validation Report

Command executed:
```powershell
python test_srp.py
```

**Observed Output:**
```text
Ran 15 tests in 9.787s

OK
```
**Exit Code:** `0` (`0` failures, `0` errors, `0` skipped).

### Test Coverage Matrix

| # | Test Case (`test_srp.py`) | Scope Validated | Status |
| :---: | :--- | :--- | :---: |
| 1 | `test_rfc5054_2048bit_safe_prime_and_appendix_b_vector` | 2048-bit safe prime & Sophie Germain `q` primality, `g=2` full-order check, exact RFC 5054 Appendix B 1024-bit vector match (`k, x, v, A, B, u, S`) | PASS |
| 2 | `test_successful_registration_and_authentication` | Registration, `S_client == S_server`, `K_client == K_server`, `M1`/`M2` mutual proof, token issuance, ephemeral secret scrubbing (`a=b=S=0, password=""`) | PASS |
| 3 | `test_duplicate_registration_rejected` | Duplicate username rejected (`False`), original verifier & salt preserved | PASS |
| 4 | `test_invalid_usernames_and_passwords_rejected` | Empty, whitespace, `:` delimiter, control char, >64 char usernames and empty/null passwords rejected | PASS |
| 5 | `test_wrong_password_and_unknown_user_generic_failure` | Wrong password diverges `S`/`K` and returns `(False, b"", None)`; unknown user returns dummy challenge & identical generic failure | PASS |
| 6 | `test_invalid_public_values_rejected` | `0`, `-1`, `N`, `N+5`, non-int for `A`/`B`, and degenerate `B = k*g^x mod N` rejected | PASS |
| 7 | `test_m1_and_m2_verification` | Bit-flipped `M1` rejected by server; bit-flipped `M2` raises `PermissionError` on client | PASS |
| 8 | `test_aes_gcm_encryption_tampering_and_nonce_reuse` | HKDF + AES-GCM-256 roundtrip, 96-bit nonce check, nonce replay rejection (`ValueError`), ciphertext tamper rejection (`InvalidTag`), AAD mismatch rejection (`InvalidTag`) | PASS |
| 9 | `test_replay_expired_session_and_logout_enforcement` | TTL expiration (`InvalidSessionError`), logout revocation, forged token rejection, post-logout route blocking | PASS |
| 10 | `test_rate_limiting_blocks_brute_force` | `RateLimiter` blocks after configured failure threshold (`RateLimitExceededError`) | PASS |
| 11 | `test_database_integrity_and_sql_injection_safety` | Parameterized SQL resists `' OR '1'='1` injection; DB dump contains no plaintext passwords | PASS |
| 12 | `test_concurrent_authentications` | 6-thread concurrent registrations, SRP-6a handshakes, and protected AES-GCM decryptions | PASS |
| 13 | `test_attack_simulator_12_scenarios` | All 12 adversarial scenarios in `AttackSimulator` pass assertions; honest weak-password crack verified | PASS |
| 14 | `test_benchmark_and_app_integration` | 5-scheme `AuthBenchmark` execution + full Streamlit `AppTest` workflow (Sign In, Dashboard, Secure Messaging, Replay/Tamper checks, Security Center, Research, Admin, Logout) | PASS |
| 15 | `test_backend_read_only_status_helpers` | `RateLimiter.get_status` and `SessionManager.get_active_sessions_summary` sanitized telemetry without exposing secrets | PASS |
