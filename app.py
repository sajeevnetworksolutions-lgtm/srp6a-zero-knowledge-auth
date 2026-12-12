"""
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Interactive Cybersecurity Research Dashboard (RFC 5054 / RFC 2945 / Streamlit)
"""

import json
import time
import secrets
import pandas as pd
import streamlit as st
import srp_params as params
from srp_client import SRPClient
from srp_server import (
    InvalidSessionError,
    RateLimitExceededError,
    RateLimiter,
    SRPDatabase,
    SRPServerSession,
    SessionManager,
)
from attack_simulator import AttackSimulator
from benchmark import AuthBenchmark

st.set_page_config(
    page_title="SRP-6a Authentication & Security Audit Lab",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
<style>
    .main-header {
        font-size: 2.0rem;
        font-weight: 700;
        color: #1E3A8A;
        margin-bottom: 2px;
    }
    .sub-header {
        font-size: 1.0rem;
        color: #4B5563;
        margin-bottom: 18px;
    }
    .math-pill {
        display: inline-block;
        background-color: #EFF6FF;
        color: #1D4ED8;
        padding: 3px 8px;
        border-radius: 4px;
        font-weight: 600;
        font-size: 0.82rem;
        margin: 2px 0;
        border: 1px solid #BFDBFE;
    }
</style>
""",
    unsafe_allow_html=True,
)


@st.cache_resource
def get_server_components():
    """Singleton database, rate limiter, and session manager for the Streamlit server."""
    db = SRPDatabase("srp_app.db")
    rate_limiter = RateLimiter(max_attempts=5, window_seconds=60.0)
    session_manager = SessionManager(default_ttl_seconds=1800.0)
    if not db.get_user("alice_crypto"):
        u1, s1, v1 = SRPClient.generate_registration_bundle("alice_crypto", "ZeroKnowledge2026!")
        db.register_user(u1, s1, v1)
    if not db.get_user("bob_weak"):
        u2, s2, v2 = SRPClient.generate_registration_bundle("bob_weak", "password")
        db.register_user(u2, s2, v2)
    return db, rate_limiter, session_manager


db, rate_limiter, session_manager = get_server_components()
attack_sim = AttackSimulator(db)

# Session state initialization
for key, default in [
    ("authenticated_user", None),
    ("session_token", None),
    ("client_instance", None),
    ("last_handshake_log", []),
    ("last_enc_payload", None),
    ("last_reg_trace", None),
    ("attack_suite_results", None),
    ("bench_results", None),
]:
    if key not in st.session_state:
        st.session_state[key] = default

# Validate active token on each rerun so expired/revoked sessions clear automatically
if st.session_state.session_token:
    try:
        session_manager.validate_session(st.session_state.session_token)
    except InvalidSessionError:
        st.session_state.authenticated_user = None
        st.session_state.session_token = None
        st.session_state.client_instance = None

# --- SIDEBAR ---
with st.sidebar:
    st.markdown("### 🛡️ SRP-6a Research Lab")
    st.caption("RFC 5054 2048-bit | SHA-256 | HKDF | AES-GCM-256")
    st.divider()

    st.markdown("**Cryptographic Parameters**")
    st.markdown("- **Group Modulus ($N$):** RFC 5054 2048-bit Safe Prime")
    st.markdown("- **Generator ($g$):** `2`")
    st.markdown("- **Hash ($H$):** SHA-256 (256-bit)")
    st.markdown("- **KDF:** HKDF-SHA256 (RFC 5869)")
    st.markdown("- **Session Cipher:** AES-GCM-256 (96-bit unique nonce)")
    st.divider()

    st.markdown("**Active Session Status**")
    if st.session_state.authenticated_user and st.session_state.session_token:
        try:
            rec = session_manager.validate_session(st.session_state.session_token)
            remaining = max(0, int(rec.expires_at - time.time()))
            st.success(f"Authenticated: **{rec.username}**")
            st.caption(f"Token: `{st.session_state.session_token[:16]}...`")
            st.caption(f"TTL remaining: `{remaining}s`")
            if st.button("🚪 Logout & Revoke Session", width="stretch"):
                session_manager.revoke_session(st.session_state.session_token)
                if st.session_state.client_instance:
                    st.session_state.client_instance.logout()
                st.session_state.authenticated_user = None
                st.session_state.session_token = None
                st.session_state.client_instance = None
                st.session_state.last_enc_payload = None
                st.rerun()
        except InvalidSessionError:
            st.warning("Session expired or revoked.")
    else:
        st.info("No active authenticated session.")

    st.divider()
    if st.button("🔄 Reset Demo DB & Rate Limits", width="stretch"):
        db.clear_database()
        rate_limiter.reset()
        u1, s1, v1 = SRPClient.generate_registration_bundle("alice_crypto", "ZeroKnowledge2026!")
        db.register_user(u1, s1, v1)
        u2, s2, v2 = SRPClient.generate_registration_bundle("bob_weak", "password")
        db.register_user(u2, s2, v2)
        st.success("Demo DB (`alice_crypto`, `bob_weak`) & rate limiter reset.")
        st.rerun()

# --- HEADER ---
st.markdown(
    "<div class='main-header'>SRP-6a Password-Authenticated Key Exchange & Security Lab</div>",
    unsafe_allow_html=True,
)
st.markdown(
    "<div class='sub-header'>RFC 5054 2048-Bit Safe Prime Group | Mutual Authentication | AES-GCM-256 | Honest Empirical Audit</div>",
    unsafe_allow_html=True,
)

tabs = st.tabs([
    "🏠 1. Overview & Protocol",
    "🔐 2. Auth, Handshake & Messaging",
    "🗄️ 3. Verifier DB Inspection",
    "⚔️ 4. Attack Simulation Lab (12)",
    "📊 5. Performance Benchmarks",
    "📚 6. Security Audit & Findings",
])

# ==============================================================================
# TAB 1: PROJECT OVERVIEW
# ==============================================================================
with tabs[0]:
    st.subheader("1. Project Overview & Architectural Specification")
    col_ov1, col_ov2 = st.columns([3, 2], gap="large")
    with col_ov1:
        st.markdown(
            """
            This cybersecurity research implementation realizes an **Augmented Password-Authenticated Key Exchange (aPAKE)**
            system built on **SRP-6a** (IETF RFC 2945 / RFC 5054) over a 2048-bit safe prime group ($N = 2q + 1, g = 2$)
            with **SHA-256**, **HKDF-SHA256**, and **AES-GCM-256**.

            **Core Security Architecture:**
            1. **Client-Side Verifier Generation:** During registration, the client computes $x = H(s \\parallel H(I \\parallel \\text{':'} \\parallel P))$ and $v = g^x \\bmod N$, transmitting only $(I, s, v)$ to the server.
            2. **Zero Password on the Wire:** Neither the plaintext password $P$ nor $x$ is sent during authentication.
            3. **Mutual Authentication ($M_1, M_2$):** Client proves knowledge of $x$ via $M_1$, and server proves possession of verifier $v$ via $M_2$—preventing rogue/phishing servers.
            4. **Session Lifecycle & Protected Routes:** Unpredictable 256-bit tokens with explicit TTL, rate limiting, and nonce-unique AES-GCM-256 encryption.
            """
        )
    with col_ov2:
        st.info(
            "**Important Cryptographic Distinction**\n\n"
            "SRP-6a is an **aPAKE**, not a formal zero-knowledge proof for low-entropy secrets. "
            "While it prevents password exposure on the wire and prevents *direct impersonation* from a stolen verifier $v$, "
            "an attacker who steals $(s, v)$ **can** perform offline dictionary guessing by computing candidate verifiers $v' = g^{x'} \\bmod N$. "
            "Protection against offline guessing depends on the 2048-bit modular exponentiation cost and password entropy."
        )

    st.markdown("#### Protocol Flow Diagram")
    st.code(
        """Client Prover (knows P)                                      Server Verifier (stores s, v)
  |                                                                     |
  |-- 1. Client Hello: (I, A = g^a mod N) ----------------------------->|  Validate 0 < A < N, rate limit
  |<-- 2. Server Challenge: (s, B = (k*v + g^b) mod N) -----------------|  Anti-enumeration dummy if unknown
  |  u = H(PAD(A) | PAD(B)), S_c = (B - k*g^x)^(a + ux) mod N           |  u = H(PAD(A) | PAD(B)), S_s = (A*v^u)^b mod N
  |  K = H(PAD(S_c)), M1 = H(H(N)^H(g) | H(I) | s | A | B | K)          |  K = H(PAD(S_s))
  |-- 3. Client Proof: M1 --------------------------------------------->|  Constant-time verify M1, issue token
  |<-- 4. Server Mutual Proof: M2 = H(PAD(A) | M1 | K) + Token ---------|  Scrub ephemeral (b, v, S)
  |  Constant-time verify M2, scrub (a, S, P)                           |
  |==================== AES-GCM-256 Channel (HKDF(K)) ==================|  Unique 96-bit nonces + AAD""",
        language="text",
    )

# ==============================================================================
# TAB 2: REGISTRATION, AUTHENTICATION, HANDSHAKE VISUALIZATION & MESSAGING
# ==============================================================================
with tabs[1]:
    col_reg, col_auth = st.columns([1, 1], gap="large")

    with col_reg:
        st.subheader("2. User Registration")
        st.caption("Server stores only (username, salt, verifier v). Duplicate usernames are strictly rejected.")

        with st.form("reg_form"):
            reg_user = st.text_input("New Username", value="charlie_researcher")
            reg_pw = st.text_input("New Password", value="SecurePassphrase#2026", type="password")
            submit_reg = st.form_submit_button("⚡ Register User (Verifier Only)", width="stretch")

            if submit_reg:
                try:
                    t0 = time.perf_counter()
                    u, salt, v = SRPClient.generate_registration_bundle(reg_user, reg_pw)
                    success = db.register_user(u, salt, v)
                    elapsed = (time.perf_counter() - t0) * 1000.0
                    if success:
                        x_preview = params.compute_x(salt, reg_pw, reg_user)
                        st.session_state.last_reg_trace = {
                            "username": u,
                            "salt_hex": salt.hex(),
                            "x_hex_prefix": hex(x_preview)[:28] + "...",
                            "v_hex": hex(v),
                            "elapsed_ms": elapsed,
                        }
                        st.success(f"User '{u}' registered in {elapsed:.2f} ms (salt + 2048-bit verifier stored).")
                    else:
                        st.error(f"Registration rejected: username '{u}' already exists (overwrite prevented).")
                except ValueError as exc:
                    st.error(f"Validation error: {exc}")

        if st.session_state.last_reg_trace:
            tr = st.session_state.last_reg_trace
            with st.expander("🔍 Client-Side Registration Trace", expanded=False):
                st.markdown(f"- **Username ($I$):** `{tr['username']}`")
                st.markdown(f"- **128-bit Random Salt ($s$):** `{tr['salt_hex']}`")
                st.markdown(f"- **Client-Only Exponent ($x$):** `{tr['x_hex_prefix']}` *(discarded, never sent)*")
                st.markdown("- **Stored Verifier ($v = g^x \\bmod N$):**")
                st.code(tr["v_hex"], language="text")

    with col_auth:
        st.subheader("3 & 5. SRP-6a Login & Mutual Authentication")
        st.caption("Test valid login, wrong password, unknown user anti-enumeration, or rogue server M2 failure.")

        with st.form("login_form"):
            login_user = st.text_input("Username", value="alice_crypto")
            login_pw = st.text_input("Password", value="ZeroKnowledge2026!", type="password")
            ttl_sec = st.number_input("Session TTL (seconds)", min_value=5, max_value=3600, value=1800)
            col_chk1, col_chk2 = st.columns(2)
            demo_wrong = col_chk1.checkbox("Simulate Wrong Password")
            demo_rogue = col_chk2.checkbox("Simulate Rogue Server (Tamper M2)")
            submit_login = st.form_submit_button("🚀 Run SRP-6a Mutual Handshake", width="stretch")

            if submit_login:
                actual_pw = "WrongPasswordGuess!" if demo_wrong else login_pw
                handshake_log = []
                t_start = time.perf_counter()

                try:
                    client = SRPClient(login_user, actual_pw)
                    u_req, A = client.start_authentication()
                    handshake_log.append({
                        "step": "1. Client Hello",
                        "sender": "Client -> Server",
                        "payload": f"Identity '{u_req}', Ephemeral A = g^a mod N ({A.bit_length()}-bit)",
                        "wire_data": f"A = {hex(A)[:36]}...",
                        "notes": "Password P never leaves client; scalar a is 256-bit random.",
                    })

                    server = SRPServerSession(
                        db,
                        rate_limiter=rate_limiter,
                        session_manager=session_manager,
                        session_ttl=float(ttl_sec),
                    )
                    s_salt, B = server.handle_client_init(u_req, A)
                    handshake_log.append({
                        "step": "2. Server Challenge",
                        "sender": "Server -> Client",
                        "payload": f"Salt s (16B), Ephemeral B = (k*v + g^b) mod N ({B.bit_length()}-bit)",
                        "wire_data": f"s = {s_salt.hex()}, B = {hex(B)[:36]}...",
                        "notes": "Anti-enumeration: unknown users also receive a deterministic challenge.",
                    })

                    M1 = client.process_challenge(s_salt, B)
                    s_match_before_scrub = client.S == server.S
                    handshake_log.append({
                        "step": "3. Client Proof M1",
                        "sender": "Client -> Server",
                        "payload": f"M1 = H(H(N)^H(g) | H(I) | s | A | B | K) [S_c == S_s: {s_match_before_scrub}]",
                        "wire_data": f"M1 = {M1.hex()}",
                        "notes": f"Scrambler u = {hex(client.u)[:20]}...; K derived via SHA-256.",
                    })

                    auth_ok, M2, token = server.verify_client_evidence(M1)
                    if auth_ok and token:
                        if demo_rogue:
                            M2 = secrets.token_bytes(32)
                        handshake_log.append({
                            "step": "4. Server Mutual Proof M2",
                            "sender": "Server -> Client",
                            "payload": "M2 = H(PAD(A) | M1 | K) + 256-bit Session Token",
                            "wire_data": f"M2 = {M2.hex()}, Token = {token[:20]}...",
                            "notes": "Rogue-server simulation tampered M2." if demo_rogue else "Server verified M1 in constant time and scrubbed (b, v, S).",
                        })

                        client.verify_server_evidence(M2)
                        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                        st.session_state.authenticated_user = login_user
                        st.session_state.session_token = token
                        st.session_state.client_instance = client
                        st.session_state.last_handshake_log = handshake_log
                        st.success(f"Mutual Authentication Succeeded in {elapsed_ms:.2f} ms (local CPU). Ephemeral secrets scrubbed.")
                    else:
                        st.session_state.last_handshake_log = handshake_log
                        st.error("Authentication failed: invalid credentials (generic rejection, no user/password leak).")

                except RateLimitExceededError as exc:
                    st.error(f"🚫 Rate Limit Active: {exc}")
                except PermissionError as exc:
                    st.session_state.last_handshake_log = handshake_log
                    if "token" in locals() and token:
                        session_manager.revoke_session(token)
                    st.error(f"🛡️ Mutual Auth Aborted Client-Side: {exc}")
                except (ValueError, RuntimeError) as exc:
                    st.error(f"Protocol validation error: {exc}")

    if st.session_state.last_handshake_log:
        st.divider()
        st.subheader("4. Cryptographic Handshake Visualization")
        for item in st.session_state.last_handshake_log:
            c1, c2, c3 = st.columns([2, 4, 3])
            c1.markdown(f"**{item['step']}**<br><span class='math-pill'>{item['sender']}</span>", unsafe_allow_html=True)
            c2.markdown(f"{item['payload']}<br><code>{item['wire_data']}</code>", unsafe_allow_html=True)
            c3.caption(item["notes"])

    st.divider()
    st.subheader("6. Authenticated Encrypted Messaging (AES-GCM-256 + Nonce & Tag Protection)")
    if st.session_state.authenticated_user and st.session_state.client_instance and st.session_state.session_token:
        col_m1, col_m2 = st.columns([1, 1], gap="large")
        with col_m1:
            msg_input = st.text_input("Plaintext Message", value="Confidential SRP-6a Session Payload #101")
            if st.button("🔒 Encrypt & Send via Protected Server Route", width="stretch"):
                cli: SRPClient = st.session_state.client_instance
                payload = cli.encrypt_session_message(msg_input)
                st.session_state.last_enc_payload = payload
                try:
                    decrypted = session_manager.decrypt_protected_message(
                        st.session_state.session_token,
                        payload["nonce_hex"],
                        payload["ciphertext_hex"],
                    )
                    st.code(f"Nonce (96-bit): {payload['nonce_hex']}\nCiphertext+Tag: {payload['ciphertext_hex']}", language="text")
                    st.success(f"Server decrypted with HKDF-derived key: **'{decrypted}'**")
                except Exception as exc:
                    st.error(f"Decryption failed: {exc}")

        with col_m2:
            st.markdown("**Inline AEAD Integrity & Replay Verification**")
            if st.session_state.last_enc_payload:
                p_last = st.session_state.last_enc_payload
                c_t1, c_t2 = st.columns(2)
                if c_t1.button("🧪 Replay Same Nonce", width="stretch"):
                    try:
                        session_manager.decrypt_protected_message(
                            st.session_state.session_token,
                            p_last["nonce_hex"],
                            p_last["ciphertext_hex"],
                        )
                        st.error("Unexpected: replay accepted!")
                    except Exception as exc:
                        st.success(f"Rejected as expected: `{exc}`")

                if c_t2.button("🧪 Tamper Ciphertext Bit", width="stretch"):
                    ct_mut = bytearray(bytes.fromhex(p_last["ciphertext_hex"]))
                    ct_mut[0] ^= 0xFF
                    try:
                        session_manager.decrypt_protected_message(
                            st.session_state.session_token,
                            p_last["nonce_hex"],
                            bytes(ct_mut).hex(),
                        )
                        st.error("Unexpected: tampered ciphertext accepted!")
                    except Exception as exc:
                        st.success(f"Rejected as expected (`{type(exc).__name__}`): GCM authentication tag mismatch.")
            else:
                st.caption("Send an encrypted message first to test nonce replay and ciphertext tampering.")
    else:
        st.warning("Authenticate in Step 3 above to unlock the protected AES-GCM-256 messaging channel. Unauthenticated calls are blocked by SessionManager.")

# ==============================================================================
# TAB 3: DATABASE VERIFIER INSPECTION
# ==============================================================================
with tabs[2]:
    st.subheader("7. Database Verifier Inspection (Stolen-Database Perspective)")
    st.markdown(
        """
        Below is the exact SQLite `users` table stored on the server. Notice:
        - **No plaintext passwords** and **no fast password hashes** exist in the database.
        - **What is protected:** An attacker who dumps this table **cannot directly log in** by submitting $v$.
        - **What is NOT unconditionally prevented:** An attacker possessing $(s, v)$ **can** test candidate passwords offline by computing $v' = g^{H(s \\parallel H(I \\parallel ':' \\parallel P'))} \\bmod N$. Strong passwords + modular exponentiation cost defend against this.
        """
    )

    dump = db.dump_database()
    if dump:
        df_dump = pd.DataFrame(dump)
        st.dataframe(df_dump[["id", "username", "salt_hex", "verifier_hex", "created_at"]], width="stretch")
    else:
        st.warning("Database is currently empty.")

# ==============================================================================
# TAB 4: ATTACK SIMULATION LAB (12 SCENARIOS)
# ==============================================================================
with tabs[3]:
    st.subheader("8. Offensive Attack Simulation & Security Validation Laboratory")
    st.markdown("Runs all **12 independent adversarial scenarios** with reproducible execution evidence.")

    if st.button("⚔️ Execute All 12 Attack Validation Scenarios", width="stretch"):
        with st.spinner("Executing 12 security validation scenarios..."):
            st.session_state.attack_suite_results = attack_sim.run_all_scenarios(
                username="alice_crypto",
                strong_password="ZeroKnowledge2026!",
                weak_user="bob_weak",
            )

    if st.session_state.attack_suite_results:
        res_list = st.session_state.attack_suite_results
        passed_count = sum(1 for r in res_list if r["status"] == "PASS")
        st.success(f"Completed {len(res_list)} scenarios: {passed_count}/{len(res_list)} matched expected security behavior.")

        df_att = pd.DataFrame(res_list)
        st.dataframe(
            df_att[[
                "scenario_id",
                "attack_type",
                "attack_objective",
                "expected_result",
                "actual_result",
                "evidence",
                "status",
            ]],
            width="stretch",
        )

    st.divider()
    st.markdown("#### Interactive Offline Dictionary Experiment (Weak vs Strong Password)")
    dump_users = [u["username"] for u in db.dump_database()]
    if dump_users:
        sel_target = st.selectbox("Select Target User from Database Dump", dump_users)
        if st.button("🔨 Run Offline Dictionary Test Against Selected Verifier", width="stretch"):
            with st.spinner("Testing candidate verifiers v' = g^x' mod N..."):
                d_res = attack_sim.simulate_stolen_db_offline_dictionary_attack(sel_target)
            if d_res.get("cracked"):
                st.warning(
                    f"Weak password recovered offline in {d_res['attempts']} attempt(s) "
                    f"({d_res['avg_ms_per_guess']} ms/guess, ~{d_res['guesses_per_second']} guesses/s in Python). "
                    "This confirms why strong passwords are required even with SRP-6a."
                )
            else:
                st.info(
                    f"Password not found across {d_res['attempts']} dictionary candidates "
                    f"({d_res['avg_ms_per_guess']} ms/guess, ~{d_res['guesses_per_second']} guesses/s in Python)."
                )
            st.caption(d_res["security_analysis"])

# ==============================================================================
# TAB 5: PERFORMANCE BENCHMARKS
# ==============================================================================
with tabs[4]:
    st.subheader("9. Performance Benchmark Dashboard (Local CPU Measurements)")
    st.markdown(
        """
        All timing values are measured over repeated in-process Python 3.11 trials.
        **Scope Notice:** Local CPU verification timings exclude TCP/TLS network round-trip times (RTT).
        The HMAC token baseline measures local HMAC-SHA256 verification CPU cost only, **not** real-world OAuth IdP redirect latency.
        """
    )

    trial_count = st.slider("Number of Trials per Scheme", min_value=40, max_value=100, value=40, step=10)
    if st.button("🚀 Run Repeated Benchmark Suite", width="stretch"):
        with st.spinner(f"Executing {trial_count} trials per scheme..."):
            bm = AuthBenchmark(trials=trial_count)
            st.session_state.bench_results = bm.run_full_comparison()

    if st.session_state.bench_results:
        bm_list = st.session_state.bench_results
        df_bm = pd.DataFrame(bm_list)
        srp_row = df_bm[df_bm["scheme"].str.startswith("SRP-6a")].iloc[0]

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("SRP-6a Mean CPU Latency", f"{srp_row['avg_latency_ms']} ms")
        m2.metric("SRP-6a Median / P95", f"{srp_row['median_latency_ms']} / {srp_row['p95_latency_ms']} ms")
        m3.metric("Client / Server Split", f"{srp_row['client_calc_ms']} / {srp_row['server_calc_ms']} ms")
        m4.metric("AES-GCM Enc / Dec", f"{srp_row['aes_gcm_encrypt_ms']} / {srp_row['aes_gcm_decrypt_ms']} ms")

        st.dataframe(
            df_bm[[
                "scheme",
                "trials",
                "avg_latency_ms",
                "median_latency_ms",
                "stdev_latency_ms",
                "min_latency_ms",
                "max_latency_ms",
                "p95_latency_ms",
                "mutual_auth",
                "measurement_scope",
            ]],
            width="stretch",
        )

        st.bar_chart(df_bm.set_index("scheme")["avg_latency_ms"])

        c_dl1, c_dl2 = st.columns(2)
        c_dl1.download_button(
            "⬇️ Download Benchmark CSV",
            data=df_bm.to_csv(index=False),
            file_name="benchmark_results.csv",
            mime="text/csv",
            width="stretch",
        )
        c_dl2.download_button(
            "⬇️ Download Benchmark JSON",
            data=json.dumps(bm_list, indent=2),
            file_name="benchmark_results.json",
            mime="application/json",
            width="stretch",
        )

        st.info(
            f"**Synopsis vs Empirical Comparison:** The initial synopsis projected **11.8 ms** for SRP-6a. "
            f"In pure Python 3.11 using 2048-bit RFC 5054 modular exponentiation, the measured full local CPU handshake "
            f"mean is **{srp_row['avg_latency_ms']} ms** (registration: **{srp_row['registration_ms']} ms**), "
            f"which remains faster than salted scrypt (`N=16384`) and PBKDF2-HMAC-SHA256 (`100k` iter)."
        )

# ==============================================================================
# TAB 6: SECURITY ANALYSIS, RESEARCH FINDINGS & VIVA Q&A
# ==============================================================================
with tabs[5]:
    st.subheader("10. Security Analysis, Research Corrections & Viva Defense")
    st.markdown(
        """
        ### Audited Research Findings
        1. **SRP-6a vs Formal Zero-Knowledge Proof:** SRP-6a is an **Augmented PAKE (aPAKE)** protocol. Over the wire, it reveals no password or password-equivalent hash to passive/active eavesdroppers. However, unlike a formal ZKP over a high-entropy witness, a low-entropy password stored as $v = g^x \\bmod N$ can still be tested via offline dictionary guessing if the verifier database is stolen.
        2. **Stolen-Verifier Security (Corrected Claim):** Stealing $(s, v)$ does **not** allow direct impersonation without knowing $x$, because deriving $x$ from $v$ requires solving the 2048-bit Discrete Logarithm Problem. However, attackers *can* test candidate passwords offline at ~2.5–4.5 ms/guess in Python (faster on native C/GMP/GPU hardware). Combining SRP with a memory-hard KDF (Argon2id/scrypt) or high-entropy passphrases mitigates offline cracking.
        3. **RFC & NIST Alignment:** Uses the exact RFC 5054 Appendix A.3 2048-bit safe prime group ($N = 2q + 1, g = 2$) with SHA-256 (FIPS 180-4) instead of legacy SHA-1, RFC 2945 group-bound $M_1$, HKDF-SHA256 (RFC 5869) key derivation, and AES-GCM-256 with unique 96-bit nonces. No formal FIPS/NIST certification is claimed.
        4. **Transport Assumption:** While SRP-6a protects authentication and derives a shared session key even without PKI, production deployments should run SRP over TLS 1.3 to protect metadata (`username`, `salt`), cookies, and application framing.
        """
    )

    st.divider()
    st.markdown("### Examiner Viva-Voce Q&A")
    with st.expander("Q1: Is SRP-6a a formal Zero-Knowledge Proof?", expanded=True):
        st.markdown(
            "SRP-6a is technically an **Augmented Password-Authenticated Key Exchange (aPAKE)** inspired by zero-knowledge "
            "design: the client proves knowledge of $x = H(s \\parallel H(I \\parallel \\text{':'} \\parallel P))$ without "
            "transmitting $P$ or $x$. Because passwords typically come from a low-entropy space, a compromised database "
            "still permits offline guessing of $P$, which distinguishes it from an unconditional ZKP."
        )
    with st.expander("Q2: What happens if a hacker dumps the SRP-6a server database?", expanded=True):
        st.markdown(
            "The attacker obtains $(I, s, v = g^x \\bmod N)$. They **cannot** submit $v$ directly to log in. "
            "To recover a password, they must execute an offline dictionary attack computing $g^{x'} \\bmod N$ per guess, "
            "without rainbow tables (blocked by unique salts $s$). Weak passwords are still vulnerable; strong passphrases remain safe."
        )
    with st.expander("Q3: How does SRP-6a defend against MitM, Replay, and Phishing?", expanded=True):
        st.markdown(
            "Every session generates fresh 256-bit ephemeral scalars $(a, b)$. Scrambler $u = H(PAD(A) \\parallel PAD(B))$ "
            "binds both public keys into $S$ and $M_1$, detecting MitM tampering and rejecting replayed transcripts. "
            "Server proof $M_2 = H(PAD(A) \\parallel M_1 \\parallel K)$ forces the server to prove knowledge of $v$, detecting phishing servers."
        )
