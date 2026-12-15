# SRP-6a Password Authentication Protocol (2048-Bit Safe Prime)
## Client-Server Identity Verification, Security Audit, and Empirical Benchmark Suite

**Standards Referenced:** IETF RFC 2945 (SRP), IETF RFC 5054 (2048-bit Safe Prime Group), NIST FIPS 180-4 (SHA-256), IETF RFC 5869 (HKDF)  
**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth`

---

### 1. Project Overview

This project implements and audits an end-to-end **Secure Remote Password (SRP-6a)** authentication and encrypted messaging system in Python 3.11.

Unlike conventional web authentication that transmits plaintext passwords over TLS and stores salted password hashes on the server:
- **Zero Password on the Wire:** Plaintext passwords $P$ and derived exponents $x$ never leave the client during registration or login.
- **Verifier-Only Database:** The server stores only `(username, salt, verifier v = g^x mod N)` using parameterized SQLite and rejects duplicate usernames.
- **Mutual Cryptographic Verification:** Client and server prove knowledge of the shared secret $S$ via $M_1$ and $M_2$ (constant-time `secrets.compare_digest`), defending against passive eavesdropping, active MitM modification, replay attacks, and rogue phishing servers.
- **Session & AEAD Security:** Post-authentication communication uses an `HKDF-SHA256` derived **AES-GCM-256** key with unique 96-bit nonces, AAD identity binding, nonce-reuse rejection, rate limiting, and TTL-bound session revocation.

> **Cryptographic Accuracy Notice:** SRP-6a is formally an **Augmented Password-Authenticated Key Exchange (aPAKE)** protocol, not an unconditional zero-knowledge proof for low-entropy passwords. While possessing a stolen database verifier $v$ does **not** allow an attacker to log in directly, an attacker with $(s, v)$ **can** perform offline dictionary guessing by computing candidate verifiers $v' = g^{x'} \bmod N$. Security against offline cracking relies on the computational cost of 2048-bit modular exponentiation, unique salts, and strong user passwords.

---

### 2. Installation Guide

#### Prerequisites
- Python **3.11+**
- `pip`

#### Setup
```powershell
git clone https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth.git
cd srp6a-zero-knowledge-auth
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

### 3. Execution Guide

#### A. Run Automated Unit & Integration Tests (17 Tests)
```powershell
python test_srp.py
```

#### B. Run the 12-Scenario Attack Simulation Suite
```powershell
python run_attack_tests.py
```

#### C. Reproduce Full Experiments, Benchmarks (40 Trials) & Export JSON/CSV
```powershell
python run_experiments_and_output.py
```
Outputs generated: `results_summary.json`, `benchmark_results.csv`, `attack_simulation_results.csv`.

#### D. Launch the AegisSRP Cybersecurity Application
```powershell
python -m streamlit run app.py
```
Open in browser: `http://localhost:8501`

**Application Walkthrough (Demo Credentials):**
- Strong demo account: `alice_crypto` / `ZeroKnowledge2026!`
- Weak password demo account (for offline dictionary test): `bob_weak` / `password`
1. **Authentication Portal (Entry Screen):** Dark-navy SaaS Sign In & Create Account experience powered by SRP-6a.
2. **User Dashboard:** Post-login workspace displaying mutual verification status, live session TTL, security posture, and real-time authentication activity.
3. **Secure Messaging:** Interactive bidirectional **AES-GCM-256** encrypted messaging with clear plaintext vs. wire ciphertext separation plus live nonce-replay and ciphertext-tamper verification.
4. **Security Center:** Active session management, sliding-window rate-limiter status, filtered security alerts, and cryptographic configuration.
5. **Research & Evaluation:** Dedicated evaluation workspace housing the Handshake Inspector, 12-Scenario Attack Simulation Lab, 40-Trial Benchmarks, and audited research docs.
6. **Admin / Research Console:** Sanitized verifier database inspection, experiment artifacts (`results_summary.json`), and live system activity log.

---

### 4. Repository Structure

| File / Directory | Purpose |
| :--- | :--- |
| `srp_params.py` | RFC 5054 2048-bit safe prime group ($N, g=2$), `SRPGroup`, `PAD()`, SHA-256, `M1`/`M2`, `HKDF-SHA256` |
| `srp_client.py` | `SRPClient` state machine, verifier generation, challenge/proof handling, secret scrubbing, AES-GCM-256 |
| `srp_server.py` | `SRPDatabase`, `RateLimiter`, `SessionManager`, `SRPServerSession` with anti-enumeration & protected routes |
| `attack_simulator.py` | 12 independent adversarial validation scenarios |
| `benchmark.py` | 40-trial statistical CPU latency benchmarks with CSV export |
| `app.py` | AegisSRP cybersecurity SaaS application (Auth Portal, Dashboard, Secure Messaging, Security Center, Research & Evaluation, Admin Console) |
| `ui_styles.py` | Dark-navy cybersecurity SaaS CSS theme, KPI cards, status badges, and message cards |
| `.streamlit/config.toml` | Native dark-mode theme configuration for Streamlit widgets |
| `test_srp.py` | 17 unit, cryptographic vector, persistence, concurrency, AEAD, and end-to-end UI workflow tests |
| `run_attack_tests.py` | Standalone runner for the 12-scenario attack suite |
| `run_experiments_and_output.py` | Reproducible experiment runner generating JSON & CSV artifacts |
| `results_summary.json` | Full empirical results (protocol checks, 12 attack scenarios, 40-trial benchmarks) |
| `benchmark_results.csv` | Reproducible CSV table of benchmark statistics |
| `attack_simulation_results.csv` | Reproducible CSV table of all 12 attack validation scenarios |
| `docs/RESEARCH_PAPER.md` | Audited research paper (Sections I–VIII) aligned with empirical results |
| `docs/PAPER_TRACEABILITY_AND_CORRECTIONS.md` | Paper-to-code traceability matrix & correction log |
| `docs/SECURITY_AUDIT_AND_ATTACK_REPORT.md` | Security audit findings & 12-scenario attack report |
| `docs/BENCHMARK_AND_VALIDATION_REPORT.md` | 40-trial benchmark analysis & test validation report |
| `docs/ARCHITECTURE_AND_PROTOCOL.md` | System architecture, protocol spec, DB schema, API reference, limitations, & Viva Q&A |
| `docs/FINAL_QA_TEST_REPORT.md` | Master QA verdict, test matrix, bug fixes, and verified UI screenshots |
| `docs/SECURITY_TEST_REPORT.md` | Cryptographic/security controls & 12-scenario attack validation report |
| `docs/END_TO_END_WORKFLOW_REPORT.md` | Live desktop/mobile browser & AppTest workflow verification report |
| `docs/RESEARCH_AND_BENCHMARK_VALIDATION.md` | Cryptographic parameter validation & 40-trial benchmark reconciliation |
| `docs/KNOWN_ISSUES_AND_LIMITATIONS.md` | Remaining minor UI items & architectural security limitations |
| `docs/TECHNICAL_EXPLANATION.md` | Complete M.Tech technical methodology, SRP-6a math, HKDF, & AES-GCM |
| `docs/PROJECT_DEMONSTRATION_GUIDE.md` | Step-by-step AegisSRP live UI walkthrough and inspection guide |
| `docs/DEMONSTRATION_SCRIPT.md` | 10–15 minute live evaluation & panel demonstration script |
| `docs/MTECH_VIVA_QUESTIONS.md` | 65 M.Tech viva-voce technical questions and verified answers |
| `docs/PROJECT_PRESENTATION_OUTLINE.md` | 15-slide academic presentation blueprint |
| `docs/screenshots/` | Verified UI screenshots (`auth_portal.png`, `user_dashboard.png`, `secure_messaging_aead.png`) |
| `AegisSRP_MTech_Project_Presentation.pptx` | Editable 15-slide M.Tech cybersecurity presentation deck with speaker notes |
| `AegisSRP_MTech_Project_Presentation.pdf` | PDF export of the 15-slide presentation deck |
| `INSTALLATION_GUIDE.md` | Cross-platform setup, verification, and offline portability instructions |
| `AegisSRP_Laptop_Setup_and_User_Manual.pdf` | Formatted 3-page PDF manual for laptop setup, offline install & UI operations |

---

### 5. Empirical Results Summary (40 Trials, Local Python 3.11 CPU)

| Authentication Scheme | Measurement Scope | Mean (ms) | Median (ms) | P95 (ms) | Mutual Auth |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **HTTP Basic (Plaintext)** | Local CPU Base64 + compare | 0.0030 | 0.0023 | 0.0044 | NO |
| **Local HMAC Token Check** | Local CPU HMAC-SHA256 only (Non-Network) | 0.0045 | 0.0044 | 0.0056 | Partial |
| **PBKDF2-HMAC-SHA256 (100k)** | Server CPU hash verify only | 29.75 | 29.57 | 32.67 | NO |
| **Salted `scrypt` (`N=16384`)** | Server CPU hash verify only | 35.66 | 35.63 | 38.29 | NO |
| **SRP-6a (2048-bit + SHA-256)** | **Full 2-RTT protocol CPU (Client + Server)** | **18.01** | **17.69** | **20.30** | **YES ($M_1, M_2$)** |

---

### 6. Known Limitations

1. **Offline Dictionary Risk on Compromised Verifier DB:** Weak passwords can still be cracked offline from leaked `(s, v)` (~2.63 ms/guess in pure Python, faster in native C/GPU). Pair with strong passphrases or Argon2id client-side key stretching for high-risk deployments.
2. **TLS Transport Requirement:** Production deployments must run SRP-6a inside TLS 1.3 to protect usernames, salts, and session tokens.
3. **Pure-Python Arithmetic Overhead:** Pure-Python `pow()` yields ~18.01 ms uncontested local CPU handshake latency (up to ~27–43 ms under concurrent load) vs. ~11.8 ms achievable with native C/OpenSSL/GMP bindings.
4. **In-Memory State:** `RateLimiter` and `SessionManager` are in-process structures suitable for single-node evaluation.
