# Known Issues and Limitations — AegisSRP

## 1. Remaining Minor UI / UX Items (Non-Blocking)

1. **Wide `st.dataframe` Horizontal Scrolling at `1440x900`:**
   - In **Admin / Research Console** (`Registered Users & Verifier Records`), **Security Center** (`Active Session Management`), and **Research & Evaluation** (`Performance Benchmarks`), tables with many columns require horizontal scrolling inside the Streamlit dataframe container at `1440x900` when the sidebar is expanded. All data remains accessible and uncorrupted.
2. **Pre-Hydration Blank Frame on Initial Page Load:**
   - Standard Streamlit React hydration exhibits a brief blank frame at `domcontentloaded` before mounting the dark-navy UI (`0` runtime/console errors).

*(All functional and text-clipping defects discovered during QA—including the `InvalidTag` tamper probe nonce reuse, entry-screen KPI truncation, and `Channel Direction` dropdown clipping—were fixed and verified via regression tests and live browser inspection.)*

---

## 2. Architectural & Cryptographic Limitations

1. **Offline Dictionary Attack Exposure on Stolen Verifier Database:**
   - If an attacker compromises the SQLite database and obtains `(salt, verifier v)`, they cannot log in directly using `v`, **but** they can perform an offline dictionary attack by computing $v' = g^{H(s \parallel H(I \parallel \text{':'} \parallel P'))} \bmod N$.
   - Weak user passwords (`"password"`) crack offline in 1 guess (~2.05 ms/guess in Python; faster on native C/GPU). Mitigation requires strong password policies or pairing SRP with client-side memory-hard stretching (e.g., Argon2id) prior to computing $x$.
2. **Transport Layer Dependency (TLS 1.3 Required in Production):**
   - The demonstration runs over local HTTP (`localhost:8501`). In production, SRP-6a must run over TLS 1.3 to protect unencrypted handshake metadata (`username`, `salt`), session tokens, and UI cookies from network inspection or DoS stripping.
3. **Pure-Python Modular Arithmetic Latency:**
   - Pure-Python `pow()` on 2048-bit integers yields ~18–27 ms uncontested local CPU handshake latency (up to ~43 ms under heavy CPU contention) compared to ~11.8 ms achievable with native C/OpenSSL/GMP libraries.
4. **Single-Process In-Memory Session & Rate-Limit State:**
   - `RateLimiter` and `SessionManager` store state in process memory (`@st.cache_resource` in `app.py`). Horizontal multi-worker deployments require shared external backing (e.g., Redis).
5. **No Formal Certification Claimed:**
   - While using RFC 5054 2048-bit parameters, FIPS 180-4 SHA-256, RFC 5869 HKDF, and AES-GCM-256 (`cryptography` library), the project makes no claim of formal NIST/FIPS 140-3 validation or Universal Composability (UC) proof.
