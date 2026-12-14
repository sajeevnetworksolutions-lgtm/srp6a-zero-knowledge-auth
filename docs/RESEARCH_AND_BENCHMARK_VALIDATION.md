# Research and Benchmark Validation Report

**Primary Reference:** M.Tech Dissertation Synopsis & [`docs/RESEARCH_PAPER.md`](./RESEARCH_PAPER.md)  
**Reproducible Artifacts:** [`results_summary.json`](../results_summary.json), [`benchmark_results.csv`](../benchmark_results.csv), [`attack_simulation_results.csv`](../attack_simulation_results.csv)

---

## 1. Cryptographic Parameter & Primitive Validation

| Parameter / Primitive | Specification | Verified Implementation | Validation Result |
| :--- | :--- | :--- | :---: |
| **Safe Prime Modulus $N$** | RFC 5054 Appendix A.3 2048-bit prime ($N = 2q + 1$) | `srp_params.N` (`2048` bits, `256` bytes) | **PASS** (`N` and `q` pass Miller-Rabin) |
| **Generator $g$** | Primitive root modulo $N$ ($g = 2$) | `srp_params.g = 2` | **PASS** ($2^2 \not\equiv 1$, $2^q \equiv N - 1 \pmod N$) |
| **Hash & Padding** | SHA-256 (FIPS 180-4) + RFC 5054 `PAD()` | `sha256_hash` pads integers to `256` bytes | **PASS** |
| **Multiplier $k$** | $k = H(N \parallel PAD(g))$ | `srp_params.k` (`251`-bit digest) | **PASS** (Matches RFC 5054 Appendix B formula) |
| **Key Derivation (AEAD)** | HKDF-SHA256 (`RFC 5869`) | `derive_aes_key(K, salt, b"srp6a-aes-gcm-256")` | **PASS** |
| **Session Cipher** | AES-GCM-256 + 96-bit unique nonces + AAD | `SRPClient` & `SessionManager` | **PASS** |
| **RFC 5054 Appendix B Vector** | 1024-bit group + SHA-1 official values | `SRPGroup` verified `k, x, v, A, B, u, S` | **PASS** (Exact integer equality) |

---

## 2. Re-Executed 40-Trial Benchmark Results (`python run_experiments_and_output.py`)

Measured locally on Windows 11 / Python 3.11.2 (`40` trials per scheme, local CPU time excluding network RTT):

| Authentication Scheme | Measurement Scope | Mean (ms) | Median (ms) | Stdev (ms) | Min (ms) | Max (ms) | P95 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **HTTP Basic (Base64 Plaintext)** | Local CPU Base64 + compare | 0.0030 | 0.0023 | 0.0034 | 0.0017 | 0.0235 | 0.0044 |
| **Local HMAC Token Check** | Local CPU HMAC-SHA256 only (Non-Network) | 0.0045 | 0.0044 | 0.0009 | 0.0033 | 0.0080 | 0.0056 |
| **PBKDF2-HMAC-SHA256 (100k iter)** | Server CPU hash verify only | 29.75 | 29.57 | 1.69 | 26.86 | 33.99 | 32.67 |
| **Memory-Hard `scrypt` (`N=16384`)** | Server CPU hash verify only | 35.66 | 35.63 | 1.25 | 33.54 | 39.29 | 38.29 |
| **SRP-6a (2048-bit + SHA-256)** | **Full 2-RTT protocol CPU (Client + Server)** | **18.01** | **17.69** | **1.43** | **16.16** | **22.50** | **20.30** |

### SRP-6a Sub-Operation Breakdown (40 Trials)
- **Registration (`generate_registration_bundle` + SQLite insert):** Mean `2.11 ms` (`min 1.92 ms`, `max 2.99 ms`, `P95 2.36 ms`)
- **Client Compute (Phases 1–3):** Mean `10.06 ms` (`min 8.98 ms`, `max 12.66 ms`, `P95 11.77 ms`)
- **Server Compute (Phases 1–2):** Mean `7.95 ms` (`min 7.06 ms`, `max 9.84 ms`, `P95 8.97 ms`)
- **AES-GCM-256 Encrypt (128B):** Mean `0.0285 ms` (`P95 0.0395 ms`)
- **AES-GCM-256 Decrypt (128B):** Mean `0.0180 ms` (`P95 0.0277 ms`)

---

## 3. Honest Reconciliation With Synopsis / Paper Claims

1. **SRP-6a Latency (`11.8 ms` in Synopsis vs. `18.01 ms`–`43.47 ms` Measured):**
   - On an uncontested CPU (`run_experiments_and_output.py`), pure-Python 3.11 achieves **`18.01 ms` mean** (`16.16 ms` min, `20.30 ms` P95); under concurrent system/browser load (`26.82 ms` in browser UI run; `43.47 ms` in an earlier loaded run).
   - Pure-Python `pow()` does not match the `11.8 ms` native C/OpenSSL/GMP estimate in the synopsis, and real network deployments additionally add 2 TCP/TLS RTTs. All experimental outputs are reported truthfully without altering values to match the synopsis.
2. **OAuth 2.0 (`340.0 ms` in Synopsis vs. Local CPU Baseline):**
   - No real-world external OAuth IdP is queried locally; `benchmark.py` replaced the earlier `time.sleep(0.015)` simulation with a genuine CPU-only `Local HMAC Token Check` (`0.0045 ms`) explicitly labeled as non-network.
3. **Offline Dictionary & Zero-Knowledge Terminology:**
   - Reclassified accurately as **Augmented PAKE (aPAKE)**; verified experimentally that leaked `(s, v)` permits offline password guessing (`~2.05 ms/guess` in Python).
