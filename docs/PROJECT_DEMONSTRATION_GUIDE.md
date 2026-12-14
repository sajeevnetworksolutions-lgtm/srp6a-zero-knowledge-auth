# Project Demonstration Guide — AegisSRP
**M.Tech Dissertation Project:** SRP-6a Password Authentication & Secure Messaging Platform  
**Live Application URL:** `http://localhost:8501`  
**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/srp6a-zero-knowledge-auth` (`b09ae7d`)

---

## 1. Pre-Demonstration Checklist

Before presenting to the M.Tech evaluation panel:
1. Ensure dependencies are installed (`pip install -r requirements.txt`).
2. Start the application from the project root:
   ```powershell
   python -m streamlit run app.py --server.port 8501
   ```
3. Confirm [http://localhost:8501](http://localhost:8501) loads the dark-navy **AegisSRP** Authentication Portal.
4. Keep a second terminal ready to run automated verification if requested by the panel:
   - `python test_srp.py` (17 automated unit, RFC vector, security, and UI tests)
   - `python run_attack_tests.py` (12 adversarial attack scenarios)
   - `python run_experiments_and_output.py` (40-trial reproducible benchmark suite)
5. **Pre-seeded Demo Accounts:**
   - Strong-password identity: `alice_crypto` / `ZeroKnowledge2026!`
   - Weak-password identity (for offline dictionary demonstration): `bob_weak` / `password`

---

## 2. Complete Application Walkthrough

AegisSRP separates **operational product workflows** (Authentication Portal, Dashboard, Secure Messaging, Security Center) from **evaluation tools** (Research & Evaluation, Admin / Research Console).

### Workspace Map
- **Unauthenticated Sidebar:** `Authentication Portal`, `Research & Evaluation`, `Admin / Research Console`
- **Authenticated Sidebar:** User identity card with live TTL countdown, `Dashboard`, `Secure Messaging`, `Security Center`, `Research & Evaluation`, `Admin / Research Console`, and `Sign Out`.

---

## 3. Registration & Authentication Demonstration

### 3.1 Client-Side Registration (`Create Account` Tab)
1. Click the **`✨ Create Account`** tab on the right panel of the Authentication Portal.
2. Enter a username matching `^[A-Za-z0-9_.\-@]{1,64}$` (e.g., `demo_panel_01`) and a strong passphrase in both `Passphrase` and `Confirm Passphrase`.
3. Click **`Register Identity`**.
4. **What Happens Under the Hood (`SRPClient.generate_registration_bundle` & `SRPDatabase.register_user`):**
   - The client generates a 16-byte (128-bit) random salt $s$, computes $x = H(s \parallel H(I \parallel \text{":"} \parallel P))$, and computes the 2048-bit verifier $v = g^x \bmod N$.
   - Only `(username, salt, verifier)` is inserted into SQLite via parameterized SQL. Neither $P$ nor $x$ is transmitted or stored.
5. **Negative Validation Demo:**
   - Re-submit the exact same username (`demo_panel_01`): the database `UNIQUE` constraint blocks account overwrite and returns `"Username 'demo_panel_01' is already registered. Duplicate overwrite prevented."`
   - Submit an empty username or mismatched passphrases to show input validation.

### 3.2 SRP-6a Mutual Authentication (`Sign In` Tab)
1. Switch to **`🔑 Sign In`**.
2. **Failed Login & Anti-Enumeration Check:** Enter `demo_panel_01` with a wrong password (or check `Simulate Wrong Password` inside `Session & Security Test Options`). The server returns the generic alert `"Authentication failed. Verify your username and password and try again."` without leaking whether the username or password failed.
3. **Rogue Server Defense Demo (Optional):** Check `Simulate Rogue Server M2` with valid credentials. The server issues a valid challenge, but `app.py` replaces $M_2$ with random bytes; `SRPClient.verify_server_evidence` detects the mismatch in constant time, aborts the handshake, revokes the token, and displays `"Mutual authentication aborted by client: Server evidence verification failed. Rogue server detected!"`.
4. **Valid Login:** Uncheck test toggles, enter `alice_crypto` / `ZeroKnowledge2026!` (or `demo_panel_01`), and click **`Sign In with SRP-6a`**. The system transitions immediately to the **User Dashboard**.

---

## 4. SRP-6a Handshake Explanation (Live Trace)

After signing in, navigate to **`Research & Evaluation`** $\rightarrow$ **`🔍 Handshake & Protocol`** to display the live cryptographic trace captured during that exact login:

1. **Client Hello (`Client -> Server`):** Client picks a random 256-bit scalar $a \in [2^{255}, 2^{256}-1]$, computes $A = g^a \bmod N$, and sends `(I, A)`.
2. **Server Challenge (`Server -> Client`):** Server validates $0 < A < N$, checks `RateLimiter`, loads `(s, v)` (or generates an HMAC-derived dummy pair if unknown), picks a random 256-bit scalar $b$, computes $B = (k \cdot v + g^b) \bmod N$, and returns `(s, B)`.
3. **Client Proof $M_1$ (`Client -> Server`):** Both compute $u = H(PAD(A) \parallel PAD(B))$. The client computes $S_c = (B - k \cdot g^x)^{a + u x} \bmod N$, verifies $S_c = S_s$ (displayed in the trace detail as `[S_c == S_s: True]`), derives $K = H(PAD(S_c))$, and sends $M_1 = H\big((H(PAD(N)) \oplus H(PAD(g))) \parallel H(I) \parallel s \parallel PAD(A) \parallel PAD(B) \parallel K\big)$.
4. **Server Mutual Proof $M_2$ (`Server -> Client`):** Server verifies $M_1$ in constant time (`secrets.compare_digest`), generates a 256-bit session token (`secrets.token_urlsafe(32)`), scrubs `(b, v, S)`, and returns $M_2 = H(PAD(A) \parallel M_1 \parallel K)$. The client verifies $M_2$ in constant time and scrubs `(a, S, P)`.

---

## 5. User Dashboard & Secure Messaging Demonstration

### 5.1 User Dashboard
After login, highlight the 4 live KPI cards and the `Active Session Context` panel:
- **Auth Status:** `SRP-6a Verified` with actual measured local handshake latency (e.g., `~18–27 ms`) and `M1 & M2 OK` badge.
- **Session Expiration:** Live countdown (`29m 59s`) and exact expiration timestamp.
- **Security Posture:** `AES-GCM-256` with live failed-attempt count (`0/5`).
- **Secure Channel:** Live message count and nonce counters (`Sent` / `Recv`).
- **Recent Authentication & Session Activity:** Live `AuditEventLog` table reflecting every registration, failed attempt, and login performed during the demo.

### 5.2 Secure Messaging (`Secure Messaging` Workspace)
1. Select **`Client -> Server (AEAD)`** in `Channel Direction`, keep AAD as the username, type a confidential message, and click **`🔒 Encrypt & Send Payload`**.
2. Show the **Encrypted Message Ledger** card:
   - Green plaintext box (`Plaintext: ...`) clearly separated from the dark-blue wire payload block (`96-bit Nonce` + `AES-GCM-256 Ciphertext + Tag`).
   - Badge shows `VERIFIED & DECRYPTED`.
3. Switch `Channel Direction` to **`Server -> Client (AEAD)`** and send a reply to show bidirectional encryption/decryption using the `HKDF-SHA256`-derived session key.
4. **Live AEAD Defense Tests (Right Panel):**
   - Click **`🔁 Replay Last Nonce (Verify Rejection)`**: Re-submitting the identical `(nonce, ciphertext)` triggers `_seen_peer_nonces` detection and appends a crimson **`NONCE REUSE REJECTED`** card.
   - Click **`⚡ Tamper Ciphertext Bit (Verify InvalidTag)`**: Encrypts a fresh probe with an unseen 96-bit nonce, XOR-flips byte 0 of the ciphertext, and sends it to the receiver—raising `InvalidTag` and appending **`REJECTED (InvalidTag)`**.

---

## 6. Security Center Demonstration

Navigate to **`Security Center`**:
- **Active Session Management:** Displays sanitized session ID (`sha256(token)[:12]...`), username, TTL remaining in seconds, message counters, and the live TTL progress bar.
- **Controls:** Demonstrate **`🔄 Reset Rate-Limiter Counters`** or **`🚪 Revoke Current Session`** (revokes token in `SessionManager`, clears client keys, and forces re-authentication).
- **Cryptographic Configuration Card:** Displays the hardened protocol parameters (`RFC 5054 2048-bit`, `g = 2`, `SHA-256 / HKDF-SHA256`, `AES-GCM-256`, `Constant-Time Digest`, `5 failures / 60s`).
- **Security Alerts Filter:** Use `Filter Events` $\rightarrow$ `Security Alerts (Denied / Blocked / Locked)` to isolate all rejected logins, duplicate registrations, nonce replays, and tampered ciphertexts.

---

## 7. Attack Simulation Lab Demonstration

Navigate to **`Research & Evaluation`** $\rightarrow$ **`⚔️ Attack Simulation Lab (12)`**:
1. Click **`⚔️ Run All 12 Attack Scenarios`**.
2. Walk the panel through the 12-row output table showing `12/12` `PASS` across:
   - Stolen verifier impersonation (`REJECTED`), Packet replay (`REPLAY REJECTED`), Active MitM `A -> (A + 1337) mod N` (`TAMPERING DETECTED & ABORTED`), Rogue phishing server (`PHISHING SERVER DETECTED & CLIENT ABORTED`), Out-of-range parameters (`-5`, `N+1`), Small-subgroup/degenerate elements (`0`, `N`, `k*g^x mod N`), Wrong password & anti-enumeration, Session token manipulation & expiry, AES-GCM ciphertext tampering (`InvalidTag`), Nonce reuse rejection, and Online brute-force rate limiting (`5` failures $\rightarrow$ lockout).
3. **Honest Offline Dictionary Demonstration:**
   - Select `bob_weak` in `Select Compromised Verifier Target` and click **`🔨 Run Offline Dictionary Test on Verifier`**.
   - Show that `"password"` is cracked offline in **1 guess (`~2.05 ms`)**.
   - Select `alice_crypto` and re-run to show **0/46** wordlist matches at **`~2.09 ms/guess`** in Python. Explain honestly that SRP-6a slows offline cracking via 2048-bit modular exponentiation and blocks rainbow tables via unique salts, **but does not make weak passwords immune to offline dictionary attacks**.

---

## 8. Performance Benchmark & Admin Console Demonstration

### 8.1 Performance Benchmarks (`Research & Evaluation` $\rightarrow$ `📊 Performance Benchmarks`)
1. Keep the slider at **`40`** trials (or higher) and click **`🚀 Run Comparative Benchmarks`**.
2. Present the genuine local CPU metrics (archived in `results_summary.json`):
   - **SRP-6a (Full 2-RTT CPU):** Mean **`18.01 ms`** (`17.69 ms` median, `1.43 ms` stdev, `20.30 ms` P95; `~26.82 ms` when running under active browser load).
   - **Baselines:** `HTTP Basic` (`0.0030 ms`), `Local HMAC Token Check` (`0.0045 ms`, explicitly CPU-only non-network), `PBKDF2-HMAC-SHA256 100k` (`29.75 ms`), `scrypt N=16384` (`35.66 ms`).
   - **AES-GCM-256:** `0.0285 ms` encrypt / `0.0180 ms` decrypt.
3. Point out the honest variance vs. the original synopsis (`11.8 ms` native C/OpenSSL estimate vs. `18.01 ms` pure-Python `pow()` local CPU, excluding network RTT).

### 8.2 Admin / Research Console
Navigate to **`Admin / Research Console`** to verify that the SQLite `users` dump displays **only** `id`, `username`, `salt_hex`, and truncated `verifier_hex` (`0` plaintext passwords, `0` ephemeral scalars, `0` session keys, and `NO RAW TOKENS`), alongside `results_summary.json` and the full system activity log.
