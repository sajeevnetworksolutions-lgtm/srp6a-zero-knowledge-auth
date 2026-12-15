# Installation & Portability Execution Guide — AegisSRP

**Project:** AegisSRP — Zero-Exposure SRP-6a Password Authentication & Secure Messaging Platform  
**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth`

---

## 1. System Prerequisites

- **Python:** Python **3.11** or higher (`3.11+` verified)
- **Package Manager:** `pip` (with `venv` standard library module)
- **Operating Systems Supported:** Windows 10/11 (PowerShell), Linux, macOS
- **Dependencies (`requirements.txt`):**
  - `cryptography>=42.0.0` (SHA-256, HKDF-SHA256, AES-GCM-256)
  - `pandas>=2.2.0` (Benchmark and audit tabular reporting)
  - `streamlit>=1.38.0` (Web application and dashboard UI)

No external database server, Docker daemon, `.env` secrets, or cloud API keys are required. All cryptographic state and SQLite storage (`srp_app.db`) are created locally upon startup.

---

## 2. Clean Installation Steps

### Option A — From Delivery Package (`AegisSRP_MTech_Final_Delivery.zip`)

1. Extract `AegisSRP_MTech_Final_Delivery.zip`.
2. Open a terminal inside the extracted source directory:

**Windows (PowerShell):**
```powershell
cd AegisSRP_Final_Delivery\Source_Code
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

**Linux / macOS (Bash/Zsh):**
```bash
cd AegisSRP_Final_Delivery/Source_Code
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Option B — Fresh Git Clone

```powershell
git clone https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth.git
cd srp6a-zero-knowledge-auth
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## 3. Verification & Execution Commands

Run all commands from the source directory (`Source_Code/` or repository root) with `.venv` activated:

### 1. Run Automated Unit, Protocol & UI Integration Tests (17 Tests)
```powershell
python test_srp.py
```
Expected result: `Ran 17 tests ... OK` (exit code `0`), validating RFC 5054 Appendix B vectors, 2048-bit safe-prime and generator checks, registration/authentication, AES-GCM-256 tamper & nonce-reuse rejection, rate limiting, concurrency, and Streamlit AppTest integration.

### 2. Run the 12-Scenario Adversarial Attack Simulation Suite
```powershell
python run_attack_tests.py
```
Expected result: All `12/12` scenarios pass, including honest demonstration of offline dictionary guessing on a weak stolen verifier.

### 3. Reproduce Full Experiments & 40-Trial Benchmarks (Optional Regenerate)
```powershell
python run_experiments_and_output.py
```
Exports fresh `results_summary.json`, `benchmark_results.csv`, and `attack_simulation_results.csv`.

### 4. Launch the AegisSRP Cybersecurity Application
```powershell
python -m streamlit run app.py
```
Open in browser: `http://localhost:8501`

*(To specify an alternate port: `python -m streamlit run app.py --server.port 8502`)*

---

## 4. Built-In Demo Identities & Resetting Local DB

On first launch, `app.py` automatically creates `srp_app.db` using parameterized SQLite with two demonstration accounts:
- **Strong Passphrase Demo:** `alice_crypto` / `ZeroKnowledge2026!`
- **Weak Password Audit Demo:** `bob_weak` / `password`

Plaintext passwords are never stored; only `(username, salt_hex, verifier_hex)` are persisted. To reset local state back to a clean initial database, stop Streamlit and delete `srp_app.db` (or use the Admin Console reset control inside the app).

---

## 5. Offline Portability Note

If transferring the application to a machine without internet access, download wheels beforehand:
```powershell
pip download -r requirements.txt -d wheelhouse
```
Then install offline on the target computer:
```powershell
pip install --no-index --find-links=wheelhouse -r requirements.txt
```

---

## 6. Standards & Technical References

1. T. Wu, *"The SRP Authentication and Key Exchange System,"* IETF RFC 2945, Sept. 2000.
2. D. Taylor, T. Wu, N. Mavrogiannopoulos, T. Perrin, *"Using the Secure Remote Password (SRP) Protocol for TLS Authentication,"* IETF RFC 5054, Nov. 2007.
3. H. Krawczyk, P. Eronen, *"HMAC-based Extract-and-Expand Key Derivation Function (HKDF),"* IETF RFC 5869, May 2010.
4. NIST, *"Secure Hash Standard (SHS),"* FIPS PUB 180-4, Aug. 2015.
5. NIST, *"Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,"* SP 800-38D, Nov. 2007.
6. S. M. Bellovin, M. Merritt, *"Encrypted Key Exchange: Password-Based Protocols Secure Against Dictionary Attacks,"* IEEE S&P, 1992.
7. C. Percival, *"Stronger Key Derivation via Sequential Memory-Hard Functions (scrypt),"* BSDCan, 2009 / IETF RFC 7914.
