# 10–15 Minute Live Demonstration Script — AegisSRP

**Target Audience:** M.Tech Dissertation Evaluation Panel  
**Live URL:** `http://localhost:8501`  
**Total Duration:** ~12 minutes (+ 3 minutes buffer for panel questions)

---

### [00:00 – 01:30] Segment 1: Introduction & Entry Screen Overview
- **On Screen:** `Authentication Portal` (`http://localhost:8501`).
- **What to Explain:**
  - *"Good morning/afternoon members of the panel. Our project, **AegisSRP**, implements RFC 5054 SRP-6a authentication over a 2048-bit safe prime group paired with HKDF-SHA256 and AES-GCM-256 encrypted messaging."*
  - Point to the left hero panel (`Zero Wire Secret`, `Mutual Proof (M1 / M2)`, `Verifier-Only Storage`, `AEAD & Rate Guard`) and the live KPI strip (`Identities`, `Rate Guard: 5 / 60s`, `Cipher: AES-GCM-256`).
  - Clarify upfront: *"Formally, SRP-6a is an Augmented PAKE rather than an unconditional zero-knowledge proof—no password or password-equivalent hash crosses the wire or permits direct login from a stolen DB, though weak passwords remain subject to offline guessing if the verifier DB leaks."*

---

### [01:30 – 04:00] Segment 2: Registration & Duplicate Protection
- **Clicks:**
  1. Click the **`✨ Create Account`** tab.
  2. Type username `panel_demo_01` and passphrase `Panel#Demo2026!Strong` (both fields), then click **`Register Identity`**.
  3. Re-click **`Register Identity`** with the same username `panel_demo_01`.
- **Expected Result:**
  - First click: Green success banner (`Identity 'panel_demo_01' registered in ~2–12 ms (Strong Passphrase)...`).
  - Second click: Red error banner (`Username 'panel_demo_01' is already registered. Duplicate overwrite prevented.`).
- **What to Explain:**
  - Client computed 128-bit salt $s$, $x = H(s \parallel H(I \parallel \text{':'} \parallel P))$, and 2048-bit $v = g^x \bmod N$. Only `(username, salt, verifier)` reached SQLite; duplicate registration is strictly blocked to prevent account-overwrite takeover.

---

### [04:00 – 06:00] Segment 3: Failed Auth, Mutual Proof & User Dashboard
- **Clicks:**
  1. Switch to **`🔑 Sign In`**.
  2. Enter `panel_demo_01` and wrong password `WrongGuess!123`, click **`Sign In with SRP-6a`**.
  3. *(Optional 20s)* Expand `Session & Security Test Options`, check `Simulate Rogue Server M2`, enter `Panel#Demo2026!Strong`, click **`Sign In with SRP-6a`**, then uncheck it.
  4. Enter `panel_demo_01` and `Panel#Demo2026!Strong`, click **`Sign In with SRP-6a`**.
- **Expected Result:**
  - Wrong password shows generic `"Authentication failed. Verify your username and password and try again."` (anti-enumeration).
  - Rogue server toggle triggers `"Mutual authentication aborted by client: Server evidence verification failed. Rogue server detected!"`.
  - Valid login transitions to **User Dashboard** (`Welcome back, panel_demo_01`).
- **What to Explain:**
  - Point out the 4 live KPI cards (`Auth Status`, `Session Expiration`, `Security Posture`, `Secure Channel`), `Active Session Context` (`Session Digest ID`, `Scrubbed after handshake`), and `Recent Authentication & Session Activity` showing the real events just generated.

---

### [06:00 – 08:30] Segment 4: Secure Messaging & AEAD Defenses
- **Clicks:**
  1. Click **`💬 Open Secure Messaging`** (or sidebar `Secure Messaging`).
  2. Keep `Client -> Server (AEAD)`, type `"Confidential M.Tech Demo Payload"`, click **`🔒 Encrypt & Send Payload`**.
  3. Switch `Channel Direction` to `Server -> Client (AEAD)`, type `"Server Authenticated Reply"`, click **`🔒 Encrypt & Send Payload`**.
  4. In the right panel (`AEAD Integrity & Replay Verification`), click **`🔁 Replay Last Nonce (Verify Rejection)`**.
  5. Click **`⚡ Tamper Ciphertext Bit (Verify InvalidTag)`**.
- **Expected Result:**
  - Cards `#1` and `#2` show **`VERIFIED & DECRYPTED`**, clearly separating green Plaintext from blue 96-bit Nonce + AES-GCM-256 Ciphertext + Tag.
  - Card `#3` shows **`NONCE REUSE REJECTED`**.
  - Card `#4` uses a fresh nonce (`4697...` style) with a flipped ciphertext bit and shows **`REJECTED (InvalidTag)`**.
- **What to Explain:**
  - Encryption keys are separated from SRP key $K$ via `HKDF-SHA256`, every packet uses a unique 96-bit nonce and identity-bound AAD, and both replay and bit-flipping are blocked immediately.

---

### [08:30 – 09:45] Segment 5: Security Center
- **Clicks:**
  1. Select **`Security Center`** in the sidebar.
  2. Show `Active Session Management`, TTL progress bar, `Cryptographic Configuration` card, and change `Filter Events` to `Security Alerts (Denied / Blocked / Locked)`.
- **Expected Result:**
  - Filtered table displays the exact failed login, duplicate registration, nonce reuse, and `InvalidTag` events recorded during the live demo.

---

### [09:45 – 12:15] Segment 6: Research & Evaluation + Admin Console
- **Clicks:**
  1. Select **`Research & Evaluation`** in the sidebar:
     - **Tab 1 (`Handshake & Protocol`):** Show the 4-step live trace (`A`, `s`, `B`, `M1`, `M2`, `S_c == S_s: True`) captured from `panel_demo_01`.
     - **Tab 2 (`Attack Simulation Lab (12)`):** Click **`⚔️ Run All 12 Attack Scenarios`** (shows `12/12` table). Then select `bob_weak` under offline dictionary target and click **`🔨 Run Offline Dictionary Test on Verifier`**.
     - **Tab 3 (`Performance Benchmarks`):** Click **`🚀 Run Comparative Benchmarks`** (`40` trials).
  2. Select **`Admin / Research Console`** in the sidebar.
- **Expected Result & Talking Points:**
  - `bob_weak` cracks in **1 guess (`~2 ms`)**, demonstrating honestly why strong passphrases or Argon2id stretching remain necessary even with SRP-6a.
  - Benchmark shows SRP-6a local CPU handshake (`~18 ms` uncontested / `~26 ms` under live browser load) outperforms `PBKDF2 (100k)` and `scrypt (N=16384)`, while transparently explaining the gap vs. native C `11.8 ms` estimates.
  - Admin Console proves zero plaintext passwords, zero ephemeral scalars, and zero raw session tokens are exposed.

---

### [12:15 – 13:00] Segment 7: Logout & Automated Test Proof
- **Clicks & Command:**
  1. Click **`🚪 Sign Out`** in the sidebar $\rightarrow$ confirm clean return to `Authentication Portal`.
  2. *(Optional in terminal)* Run `python test_srp.py` to show **17/17 tests passing (`OK`)**, including RFC 5054 Appendix B vector verification and `AppTest` UI checks.
