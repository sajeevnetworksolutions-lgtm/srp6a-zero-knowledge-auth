# Final QA Test Report — AegisSRP (SRP-6a Authentication & Secure Messaging Platform)

**Application:** AegisSRP (`app.py` + `srp_params.py`, `srp_client.py`, `srp_server.py`, `attack_simulator.py`, `benchmark.py`, `ui_styles.py`)  
**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth`  
**Verified Commit (Code + Regression Suite):** `1576c7bef80384c3e4f0e70d596183e91270e573`  
**Test Environment:** Python `3.11.2`, `cryptography 48.0.0` (and `51.0.1` in fresh-clone venv), `streamlit 1.65.0` (and `1.68.0` in fresh-clone venv), `pandas 2.2.2` (and `3.1.2` in fresh-clone venv), Windows 11, Chromium desktop (`1440x900`) & mobile (`390x844`).

---

## 1. Executive QA Verdict

**Overall Verdict:** **PASS** *(with minor non-blocking Streamlit dataframe horizontal scroll noted in `KNOWN_ISSUES_AND_LIMITATIONS.md`)*

| # | Evaluation Dimension | Verdict | Basis / Evidence |
| :---: | :--- | :---: | :--- |
| 1 | **Application Functionality** | **PASS** | Registration, login, dashboard, bidirectional AEAD messaging, security center, research & admin console, and logout all verified live in browser and `AppTest`. |
| 2 | **SRP-6a Cryptographic Correctness** | **PASS** | 2048-bit RFC 5054 safe-prime & `g=2` order verified; exact match against RFC 5054 Appendix B official vector; `S_c == S_s`, `M1`/`M2` verified. |
| 3 | **Secure Messaging (AES-GCM-256)** | **PASS** | HKDF-SHA256 derived keys, 96-bit unique nonces, AAD binding, empty & 64 KB payloads, `InvalidTag` tamper rejection, and nonce-reuse rejection verified. |
| 4 | **Security Protections** | **PASS** | Duplicate-user rejection, anti-enumeration, rate limiter lockout, TTL expiration, logout revocation, ephemeral scrubbing, and SQL parameterization verified. |
| 5 | **Attack Simulations (12 Scenarios)** | **PASS** | All 12 scenarios in `AttackSimulator` ran cleanly; honest offline dictionary test confirmed weak passwords crack (~2.05 ms/guess) while strong passwords resist. |
| 6 | **Frontend Usability & Dark SaaS UI** | **PASS** | 0 browser console errors across desktop (`1440x900`) and mobile (`390x844`); fixes implemented for tamper probe, KPI labels, and dropdown text. |
| 7 | **Research Reproducibility** | **PASS** | 40-trial benchmarks (`benchmark.py`), `run_experiments_and_output.py`, `results_summary.json`, and CSVs reproduced and honestly reconciled with synopsis claims. |
| 8 | **Automated Testing** | **PASS** | `python test_srp.py`: **17/17 tests passed** (`OK`, exit code `0`); fresh-clone venv: **17/17 tests passed** in `8.749s`. |
| 9 | **GitHub Delivery & Fresh Clone** | **PASS** | Fresh `git clone`, clean `.venv` `pip install -r requirements.txt`, `test_srp.py` (17/17 OK), and live HTTP `200` on port `8502` verified independently. |

---

## 2. Master QA Test Case Matrix

| Test ID | Feature Tested | Testing Procedure | Expected Result | Actual Result | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **QA-01** | App Startup & Browser Console | Started `streamlit run app.py --server.port 8501`; opened in Chromium (`1440x900`) and checked console. | HTTP `200`, UI hydrates cleanly, 0 console/runtime errors. | HTTP `200`; `AegisSRP` portal rendered; 0 console errors. | **PASS** | `screenshots/auth_portal.png` |
| **QA-02** | Registration Validation & Success | Submitted empty username, mismatched passwords, then registered `qa_tester_01` (`QA_Strong#Pass2026!`). | Empty/mismatch rejected; valid user registered with `(s, v)` only. | Empty/mismatch rejected; `qa_tester_01` registered in `12.17 ms`. | **PASS** | `test_invalid_usernames_and_passwords_rejected` + Browser UI |
| **QA-03** | Duplicate Username Rejection | Re-submitted `qa_tester_01` in `Create Account` and in `test_duplicate_registration_rejected`. | Duplicate blocked; original `(salt, verifier)` preserved. | Rejected with `"Username 'qa_tester_01' is already registered. Duplicate overwrite prevented."` | **PASS** | `test_duplicate_registration_rejected` + Browser UI |
| **QA-04** | Database Persistence & No Plaintext | Closed and reopened SQLite `SRPDatabase` on disk; dumped rows. | `(salt, verifier)` persists; password never stored. | Retrieved identical `(salt, v)`; password absent from DB dump. | **PASS** | `test_database_persistence_and_no_plaintext_storage` |
| **QA-05** | SRP-6a Login, Wrong Password & Anti-Enum | Tested wrong password, nonexistent user, and valid `qa_tester_01` login via UI & unit tests. | Generic failure on bad/unknown creds; mutual auth succeeds for valid creds. | Generic `"Authentication failed..."`; valid login transitioned to Dashboard (`20.66 ms`). | **PASS** | `test_wrong_password_and_unknown_user_generic_failure` + Browser UI |
| **QA-06** | RFC 5054 2048-bit & Appendix B Vector | Checked primality of `N, q`, `ord(g=2)`, and ran `SRPGroup` on RFC 5054 Appendix B vector. | Exact match to RFC 5054 `k, x, v, A, B, u, premaster secret`. | Exact bit-for-bit equality across all Appendix B constants. | **PASS** | `test_rfc5054_2048bit_safe_prime_and_appendix_b_vector` |
| **QA-07** | Dashboard Live State & Navigation | Verified KPIs, Active Session Context, Quick Workspace Actions, and Activity Feed post-login. | Reflects live session TTL, handshake ms, message count, and real events. | All values dynamically reflected `qa_tester_01` session state. | **PASS** | `AppTest` + Browser UI |
| **QA-08** | Bidirectional AES-GCM-256 Messaging | Sent `Client -> Server`, `Server -> Client`, empty string, and 64 KB payloads; tested AAD & 100 nonces. | Exact plaintext roundtrip; 100 unique 96-bit nonces; AAD enforced. | Exact match on all payloads; `100/100` unique nonces; AAD mismatch raises `InvalidTag`. | **PASS** | `test_large_empty_bidirectional_messages_and_nonce_uniqueness`, `screenshots/secure_messaging_aead.png` |
| **QA-09** | Nonce Replay & Ciphertext Tampering | Clicked `Replay Last Nonce` and `Tamper Ciphertext Bit` in UI and tested in `test_srp.py`. | Replay raises `ValueError`; tamper raises `InvalidTag`. | Initially UI tamper hit `ValueError` due to reused nonce; fixed to use fresh probe nonce -> **`REJECTED (InvalidTag)`**. | **PASS** | `screenshots/secure_messaging_aead.png`, `test_benchmark_and_app_integration` |
| **QA-10** | Security Center, Rate Limit, Expiry & Logout | Tested 5-attempt rate limit, 0.1s TTL expiry, forged token, and sidebar `Sign Out`. | 6th attempt blocked; expired/forged/revoked tokens rejected. | All rejections confirmed; `Sign Out` returned cleanly to Auth Portal. | **PASS** | `test_rate_limiting_blocks_brute_force`, `test_replay_expired_session_and_logout_enforcement` |
| **QA-11** | Research Lab (12 Attacks + 40-Trial Bench) | Executed 12 attack scenarios and 40-trial benchmarks via CLI and UI. | 12/12 pass spec; genuine CPU stats exported to JSON/CSV. | 12/12 `PASS`; SRP-6a 40-trial mean `18.01 ms` (`run_experiments_and_output.py`) / `26.82 ms` (browser session). | **PASS** | `results_summary.json`, `benchmark_results.csv`, `attack_simulation_results.csv` |
| **QA-12** | Admin Console & Secret Protection | Inspected registered users, verifier table, artifacts, and audit feed. | No plaintext passwords, `a, b, S, K`, or raw tokens exposed. | Sanitized prefixes only; `Plaintext passwords stored: 0`, `NO RAW TOKENS`. | **PASS** | Browser UI + `test_backend_read_only_status_helpers` |
| **QA-13** | Responsive Mobile (`390x844`) & Desktop (`1440x900`) | Resized browser to `390x844` and `1440x900` across all views. | Clean collapse/stacking, zero horizontal page overflow. | Sidebar collapsed cleanly; cards stacked without clipping. | **PASS** | Browser QA steps 45–54 |
| **QA-14** | Fresh-Clone Independent Verification | Cloned GitHub repo into clean scratch dir, created `.venv`, installed `requirements.txt`, ran `test_srp.py`, probed port `8502`. | Clean install, 17/17 tests pass, HTTP `200` on port `8502`. | `17 tests in 8.749s OK`; `FRESH_CLONE_HTTP_STATUS: 200`. | **PASS** | Fresh-clone log (`1576c7b`) |

---

## 3. Defects Found & Fixes Implemented During QA

1. **Fixed — `Tamper Ciphertext Bit` UI probe raised `ValueError` instead of `InvalidTag`:**
   - **Root Cause:** `app.py` mutated `last_p["ciphertext_hex"]` while reusing `last_p["nonce_hex"]`, which had already been recorded in `seen_peer_nonces`, causing the nonce-reuse guard to reject the packet before AES-GCM tag verification ran.
   - **Fix:** Updated the tamper probe in `app.py` to encrypt a fresh probe payload with an unseen 96-bit nonce and flip byte 0 of its ciphertext, ensuring genuine `InvalidTag` verification. Added regression assertion `self.assertEqual(..., "REJECTED (InvalidTag)")` in `test_srp.py` and re-verified in the live browser (`screenshots/secure_messaging_aead.png`).
2. **Fixed — Entry Screen KPI Header Truncation (`1440x900`):**
   - **Root Cause:** Long uppercase labels (`REGISTERED IDENTITIES`, `BRUTE-FORCE GUARD`, `SESSION CIPHER`) truncated in 3-column layout.
   - **Fix:** Shortened to `Identities`, `Rate Guard`, and `Cipher` in `app.py`; verified full display in live browser.
3. **Fixed — Secure Messaging `Channel Direction` Dropdown Clipping:**
   - **Root Cause:** Verbose option label `"Client -> Server (Encrypt on Client, Decrypt on Server)"` clipped mid-word inside the select control.
   - **Fix:** Shortened to `"Client -> Server (AEAD)"` and `"Server -> Client (AEAD)"`; verified full rendering in live browser.

---

## 4. Verified UI Evidence

### Authentication Portal (`1440x900`)
![AegisSRP Authentication Portal](screenshots/auth_portal.png)

### Secure Messaging — Verified AEAD, Nonce Reuse Rejection & `InvalidTag` Tamper Rejection
![AegisSRP Secure Messaging AEAD Ledger](screenshots/secure_messaging_aead.png)
