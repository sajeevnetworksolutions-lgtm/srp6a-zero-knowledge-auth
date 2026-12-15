"""
AegisSRP — SRP-6a Password Authentication & Secure Messaging Platform
Cybersecurity SaaS Frontend powered by RFC 5054 SRP-6a, HKDF-SHA256, and AES-GCM-256.
"""

from collections import deque
from datetime import datetime
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, List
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
from ui_styles import (
    inject_saas_theme,
    render_badge,
    render_kpi_card,
    render_message_card,
    render_page_header,
)

st.set_page_config(
    page_title="AegisSRP | Zero-Exposure Identity & Secure Messaging",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_saas_theme()


class AuditEventLog:
    """Thread-safe ring buffer recording real authentication, session, and AEAD events."""

    def __init__(self, maxlen: int = 200):
        self._lock = threading.RLock()
        self._events: deque = deque(maxlen=maxlen)

    def record(self, event_type: str, actor: str, status: str, details: str) -> None:
        with self._lock:
            self._events.appendleft(
                {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "event_type": event_type,
                    "actor": actor,
                    "status": status,
                    "details": details,
                }
            )

    def list_events(self) -> List[Dict[str, str]]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


@st.cache_resource
def get_platform_services():
    """Initialize singleton backend services for the application."""
    db = SRPDatabase("srp_app.db")
    rate_limiter = RateLimiter(max_attempts=5, window_seconds=60.0)
    session_manager = SessionManager(default_ttl_seconds=1800.0)
    audit_log = AuditEventLog(maxlen=250)

    if not db.get_user("alice_crypto"):
        u1, s1, v1 = SRPClient.generate_registration_bundle("alice_crypto", "ZeroKnowledge2026!")
        db.register_user(u1, s1, v1)
        audit_log.record("USER_SEEDED", "alice_crypto", "SUCCESS", "Demo strong-password identity provisioned.")
    if not db.get_user("bob_weak"):
        u2, s2, v2 = SRPClient.generate_registration_bundle("bob_weak", "password")
        db.register_user(u2, s2, v2)
        audit_log.record("USER_SEEDED", "bob_weak", "SUCCESS", "Demo weak-password identity provisioned for audit.")

    return db, rate_limiter, session_manager, audit_log


db, rate_limiter, session_manager, audit_log = get_platform_services()
attack_sim = AttackSimulator(db)

# Session state initialization
STATE_DEFAULTS: Dict[str, Any] = {
    "authenticated_user": None,
    "session_token": None,
    "client_instance": None,
    "last_handshake_ms": None,
    "last_handshake_trace": [],
    "messages": [],
    "last_enc_payload": None,
    "attack_suite_results": None,
    "bench_results": None,
    "nav_section": "Authentication Portal",
    "auth_mode": "Sign In",
    "login_notice": None,
}
for k, v in STATE_DEFAULTS.items():
    if k not in st.session_state:
        st.session_state[k] = v

# Validate active session on every rerun (enforces TTL and revocation)
active_session = None
if st.session_state.session_token:
    try:
        active_session = session_manager.validate_session(st.session_state.session_token)
    except InvalidSessionError:
        expired_user = st.session_state.authenticated_user or "unknown"
        audit_log.record("SESSION_EXPIRED", expired_user, "INFO", "Session expired or was revoked.")
        st.session_state.authenticated_user = None
        st.session_state.session_token = None
        st.session_state.client_instance = None
        st.session_state.last_enc_payload = None
        st.session_state.nav_section = "Authentication Portal"
        st.session_state.login_notice = ("warning", "Your session expired or was revoked. Please sign in again.")


def _password_strength(pw: str) -> tuple[str, str]:
    score = 0
    if len(pw) >= 12:
        score += 1
    if any(c.isupper() for c in pw) and any(c.islower() for c in pw):
        score += 1
    if any(c.isdigit() for c in pw):
        score += 1
    if any(not c.isalnum() for c in pw):
        score += 1
    if score >= 4:
        return "Strong Passphrase", "emerald"
    if score >= 2:
        return "Moderate", "amber"
    return "Weak (Offline Crack Risk)", "crimson"


def _perform_logout() -> None:
    user = st.session_state.authenticated_user or "unknown"
    if st.session_state.session_token:
        session_manager.revoke_session(st.session_state.session_token)
    if st.session_state.client_instance:
        st.session_state.client_instance.logout()
    audit_log.record("SESSION_LOGOUT", user, "SUCCESS", "Session token revoked and client keys scrubbed.")
    st.session_state.authenticated_user = None
    st.session_state.session_token = None
    st.session_state.client_instance = None
    st.session_state.last_enc_payload = None
    st.session_state.messages = []
    st.session_state.nav_section = "Authentication Portal"


def _execute_srp_login(username: str, password: str, ttl_seconds: float, simulate_rogue_m2: bool) -> None:
    handshake_trace: List[Dict[str, str]] = []
    t_start = time.perf_counter()

    client = SRPClient(username, password)
    u_req, A = client.start_authentication()
    handshake_trace.append(
        {
            "step": "1. Client Hello",
            "direction": "Client -> Server",
            "detail": f"Identity '{u_req}', Ephemeral A = g^a mod N ({A.bit_length()}-bit)",
            "wire": f"A = {hex(A)[:40]}...",
        }
    )

    server = SRPServerSession(
        db,
        rate_limiter=rate_limiter,
        session_manager=session_manager,
        session_ttl=ttl_seconds,
    )
    s_salt, B = server.handle_client_init(u_req, A)
    handshake_trace.append(
        {
            "step": "2. Server Challenge",
            "direction": "Server -> Client",
            "detail": f"16-byte salt s, Ephemeral B = (kv + g^b) mod N ({B.bit_length()}-bit)",
            "wire": f"s = {s_salt.hex()} | B = {hex(B)[:32]}...",
        }
    )

    M1 = client.process_challenge(s_salt, B)
    s_matched = client.S == server.S
    handshake_trace.append(
        {
            "step": "3. Client Proof M1",
            "direction": "Client -> Server",
            "detail": f"M1 = H(H(N)^H(g) | H(I) | s | A | B | K) [S_c == S_s: {s_matched}]",
            "wire": f"M1 = {M1.hex()}",
        }
    )

    auth_ok, M2, token = server.verify_client_evidence(M1)
    if not auth_ok or not token:
        st.session_state.last_handshake_trace = handshake_trace
        audit_log.record(
            "LOGIN_FAILED",
            username,
            "DENIED",
            "M1 verification rejected (invalid credentials or unknown user; generic response).",
        )
        st.error("Authentication failed. Verify your username and password and try again.")
        return

    if simulate_rogue_m2:
        M2 = secrets.token_bytes(32)

    handshake_trace.append(
        {
            "step": "4. Server Mutual Proof M2",
            "direction": "Server -> Client",
            "detail": "M2 = H(PAD(A) | M1 | K) + 256-bit Session Token",
            "wire": f"M2 = {M2.hex()} | Token = {token[:14]}...",
        }
    )

    try:
        client.verify_server_evidence(M2)
    except PermissionError as exc:
        session_manager.revoke_session(token)
        st.session_state.last_handshake_trace = handshake_trace
        audit_log.record("ROGUE_SERVER_ABORT", username, "BLOCKED", str(exc))
        st.error(f"Mutual authentication aborted by client: {exc}")
        return

    elapsed_ms = (time.perf_counter() - t_start) * 1000.0
    st.session_state.authenticated_user = username
    st.session_state.session_token = token
    st.session_state.client_instance = client
    st.session_state.last_handshake_ms = round(elapsed_ms, 2)
    st.session_state.last_handshake_trace = handshake_trace
    st.session_state.messages = []
    st.session_state.last_enc_payload = None
    st.session_state.nav_section = "Dashboard"
    st.session_state.login_notice = None
    audit_log.record(
        "LOGIN_SUCCESS",
        username,
        "VERIFIED",
        f"Mutual SRP-6a authentication succeeded in {elapsed_ms:.2f} ms (TTL={int(ttl_seconds)}s).",
    )
    st.rerun()


# ==============================================================================
# SIDEBAR NAVIGATION
# ==============================================================================
with st.sidebar:
    st.markdown(
        f"""
        <div style="display:flex;align-items:center;gap:0.65rem;padding:0.25rem 0 0.75rem 0;">
            <div style="width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#2563EB,#0284C7);display:flex;align-items:center;justify-content:center;font-size:1.15rem;box-shadow:0 4px 12px rgba(37,99,235,0.22);">🛡️</div>
            <div>
                <div style="font-weight:700;font-size:1.08rem;color:#0F172A;line-height:1.1;">AegisSRP</div>
                <div style="font-size:0.72rem;color:#0284C7;font-weight:600;letter-spacing:0.05em;">ZERO-EXPOSURE IAM</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if active_session:
        ttl_rem = max(0, int(active_session.expires_at - time.time()))
        mins, secs = divmod(ttl_rem, 60)
        initials = active_session.username[:2].upper()
        st.markdown(
            f"""
            <div style="background:#ECFDF5;border:1px solid #A7F3D0;border-radius:12px;padding:0.85rem;margin-bottom:0.85rem;">
                <div style="display:flex;align-items:center;gap:0.65rem;">
                    <div style="width:34px;height:34px;border-radius:50%;background:#D1FAE5;border:1px solid #10B981;display:flex;align-items:center;justify-content:center;font-weight:700;color:#047857;font-size:0.82rem;">{initials}</div>
                    <div style="overflow:hidden;">
                        <div style="font-weight:600;font-size:0.9rem;color:#0F172A;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{active_session.username}</div>
                        <div style="font-size:0.74rem;color:#047857;font-weight:600;">● Mutual Session ({mins}m {secs}s)</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        nav_options = [
            "Dashboard",
            "Secure Messaging",
            "Security Center",
            "Research & Evaluation",
            "Admin / Research Console",
        ]
    else:
        st.markdown(
            """
            <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:0.75rem;margin-bottom:0.85rem;box-shadow:0 2px 6px rgba(15,23,42,0.03);">
                <div style="font-size:0.78rem;color:#64748B;">Identity Status</div>
                <div style="font-size:0.88rem;font-weight:600;color:#0F172A;margin-top:0.15rem;">○ Unauthenticated</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        nav_options = [
            "Authentication Portal",
            "Research & Evaluation",
            "Admin / Research Console",
        ]

    if st.session_state.nav_section not in nav_options:
        st.session_state.nav_section = nav_options[0]

    selected_nav = st.radio(
        "Workspace Navigation",
        options=nav_options,
        index=nav_options.index(st.session_state.nav_section),
        label_visibility="collapsed",
    )
    if selected_nav != st.session_state.nav_section:
        st.session_state.nav_section = selected_nav
        st.rerun()

    if active_session:
        if st.button("🚪 Sign Out", key="sidebar_logout", width="stretch"):
            _perform_logout()
            st.rerun()

    st.divider()
    st.markdown(
        """
        <div style="font-size:0.76rem;color:#475569;line-height:1.55;">
            <strong style="color:#0F172A;">Cryptographic Suite</strong><br>
            • RFC 5054 2048-bit Group<br>
            • SHA-256 + HKDF-SHA256<br>
            • AES-GCM-256 (96-bit Nonce)
        </div>
        """,
        unsafe_allow_html=True,
    )


# ==============================================================================
# VIEW 1: AUTHENTICATION PORTAL (LOGIN / REGISTRATION)
# ==============================================================================
def render_auth_portal() -> None:
    if st.session_state.login_notice:
        level, msg = st.session_state.login_notice
        if level == "warning":
            st.warning(msg)
        else:
            st.info(msg)

    col_left, col_right = st.columns([1.05, 1.0], gap="large")

    with col_left:
        st.markdown(
            f"""
            <div class="aegis-hero-card">
                {render_badge("RFC 5054 • SRP-6a • AES-GCM-256", "cyan")}
                <h1 style="margin:0.85rem 0 0.55rem 0;font-size:2.05rem;line-height:1.18;">
                    Zero-Exposure Identity &amp; Encrypted Messaging
                </h1>
                <p style="color:#475569;font-size:0.98rem;line-height:1.6;margin-bottom:1.25rem;">
                    Authenticate without transmitting passwords or password-equivalent hashes.
                    Both client and server mutually prove knowledge via 2048-bit finite-field cryptography
                    and establish an end-to-end encrypted AES-GCM-256 session.
                </p>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.75rem;margin-top:0.5rem;">
                    <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:0.8rem;box-shadow:0 2px 6px rgba(15,23,42,0.03);">
                        <div style="color:#0284C7;font-weight:600;font-size:0.86rem;">Zero Wire Secret</div>
                        <div style="color:#475569;font-size:0.79rem;margin-top:0.2rem;">Plaintext P and exponent x never leave the client.</div>
                    </div>
                    <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:0.8rem;box-shadow:0 2px 6px rgba(15,23,42,0.03);">
                        <div style="color:#047857;font-weight:600;font-size:0.86rem;">Mutual Proof (M1 / M2)</div>
                        <div style="color:#475569;font-size:0.79rem;margin-top:0.2rem;">Detects rogue phishing servers &amp; MitM tampering.</div>
                    </div>
                    <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:0.8rem;box-shadow:0 2px 6px rgba(15,23,42,0.03);">
                        <div style="color:#1D4ED8;font-weight:600;font-size:0.86rem;">Verifier-Only Storage</div>
                        <div style="color:#475569;font-size:0.79rem;margin-top:0.2rem;">Server stores only (s, v = g^x mod N); blocks direct impersonation.</div>
                    </div>
                    <div style="background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;padding:0.8rem;box-shadow:0 2px 6px rgba(15,23,42,0.03);">
                        <div style="color:#B45309;font-weight:600;font-size:0.86rem;">AEAD &amp; Rate Guard</div>
                        <div style="color:#475569;font-size:0.79rem;margin-top:0.2rem;">HKDF-SHA256 keys, 96-bit unique nonces, and lockout guard.</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Live system telemetry strip
        users_count = len(db.dump_database())
        rl_summary = rate_limiter.get_status()
        s_col1, s_col2, s_col3 = st.columns(3)
        with s_col1:
            render_kpi_card("Identities", str(users_count), "Verifier-only SQLite", "ONLINE", "emerald")
        with s_col2:
            render_kpi_card("Rate Guard", f"{rl_summary['max_attempts']} / {int(rl_summary['window_seconds'])}s", f"Locked accounts: {rl_summary['locked_count']}", "ACTIVE", "blue")
        with s_col3:
            render_kpi_card("Cipher", "AES-GCM-256", "HKDF-SHA256 derived", "READY", "cyan")

    with col_right:
        auth_tabs = st.tabs(["🔑 Sign In", "✨ Create Account"])

        with auth_tabs[0]:
            with st.form("saas_login_form", clear_on_submit=False):
                st.markdown("#### Sign In to AegisSRP")
                st.caption("Authenticate via 2-RTT SRP-6a mutual key exchange.")
                login_user = st.text_input("Username", value="alice_crypto", placeholder="e.g. alice_crypto")
                login_pw = st.text_input("Password", value="ZeroKnowledge2026!", type="password", placeholder="Enter passphrase")

                with st.expander("Session & Security Test Options", expanded=False):
                    ttl_sec = st.number_input("Session Timeout (seconds)", min_value=5, max_value=7200, value=1800)
                    c_opt1, c_opt2 = st.columns(2)
                    sim_wrong = c_opt1.checkbox("Simulate Wrong Password")
                    sim_rogue = c_opt2.checkbox("Simulate Rogue Server M2")

                submitted = st.form_submit_button("Sign In with SRP-6a", width="stretch")
                if submitted:
                    try:
                        effective_pw = "InvalidPasswordAttempt!99" if sim_wrong else login_pw
                        with st.spinner("Executing 2048-bit SRP-6a mutual handshake..."):
                            _execute_srp_login(login_user.strip(), effective_pw, float(ttl_sec), sim_rogue)
                    except RateLimitExceededError as exc:
                        audit_log.record("RATE_LIMIT_TRIGGERED", login_user.strip(), "LOCKED", str(exc))
                        st.error(f"Account temporarily locked: {exc}")
                    except ValueError as exc:
                        st.error(f"Input validation error: {exc}")

            st.caption("Demo identities: `alice_crypto` (`ZeroKnowledge2026!`) • `bob_weak` (`password`)")

        with auth_tabs[1]:
            with st.form("saas_register_form", clear_on_submit=False):
                st.markdown("#### Register New Identity")
                st.caption("Your password never leaves your client; only salt and verifier v = g^x mod N are stored.")
                reg_user = st.text_input("Choose Username", placeholder="letters, digits, _ . - @ (1-64 chars)")
                reg_pw = st.text_input("Passphrase", type="password", placeholder="Use >= 12 mixed characters")
                reg_pw2 = st.text_input("Confirm Passphrase", type="password", placeholder="Re-enter passphrase")
                reg_submitted = st.form_submit_button("Register Identity", width="stretch")

                if reg_submitted:
                    clean_user = reg_user.strip()
                    if reg_pw != reg_pw2:
                        st.error("Passwords do not match.")
                    else:
                        try:
                            t0 = time.perf_counter()
                            u, salt, v = SRPClient.generate_registration_bundle(clean_user, reg_pw)
                            ok = db.register_user(u, salt, v)
                            reg_ms = (time.perf_counter() - t0) * 1000.0
                            if ok:
                                strength_lbl, _ = _password_strength(reg_pw)
                                audit_log.record(
                                    "USER_REGISTERED",
                                    u,
                                    "SUCCESS",
                                    f"Registered 2048-bit verifier in {reg_ms:.2f} ms (strength: {strength_lbl}).",
                                )
                                st.success(
                                    f"Identity '{u}' registered in {reg_ms:.2f} ms ({strength_lbl}). "
                                    "Switch to the Sign In tab to authenticate."
                                )
                            else:
                                audit_log.record(
                                    "DUPLICATE_REGISTRATION",
                                    clean_user,
                                    "REJECTED",
                                    "Duplicate username registration blocked.",
                                )
                                st.error(f"Username '{u}' is already registered. Duplicate overwrite prevented.")
                        except ValueError as exc:
                            st.error(f"Registration validation error: {exc}")


# ==============================================================================
# VIEW 2: USER DASHBOARD (POST-LOGIN HOME)
# ==============================================================================
def render_user_dashboard() -> None:
    if not active_session:
        render_auth_portal()
        return

    ttl_rem = max(0, int(active_session.expires_at - time.time()))
    mins, secs = divmod(ttl_rem, 60)
    exp_str = datetime.fromtimestamp(active_session.expires_at).strftime("%H:%M:%S")
    rl_user = rate_limiter.get_status(active_session.username)
    handshake_ms = st.session_state.last_handshake_ms

    render_page_header(
        f"Welcome back, {active_session.username}",
        "Your identity is mutually verified via SRP-6a and protected by HKDF-derived AES-GCM-256.",
        "MUTUAL AUTH VERIFIED (M1/M2)",
        "emerald",
    )

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Auth Status",
            "SRP-6a Verified",
            f"Handshake: {handshake_ms} ms" if handshake_ms is not None else "2048-bit RFC 5054",
            "M1 & M2 OK",
            "emerald",
        )
    with k2:
        render_kpi_card(
            "Session Expiration",
            f"{mins}m {secs}s",
            f"Expires at {exp_str}",
            "TTL ACTIVE",
            "cyan",
        )
    with k3:
        render_kpi_card(
            "Security Posture",
            "AES-GCM-256",
            f"Failures in window: {rl_user['failed_attempts']}/{rl_user['max_attempts']}",
            "CLEAR" if not rl_user["locked"] else "LOCKED",
            "blue",
        )
    with k4:
        msg_count = len(st.session_state.messages)
        render_kpi_card(
            "Secure Channel",
            f"{msg_count} Messages",
            f"Sent: {len(active_session.used_nonces)} | Recv: {len(active_session.seen_peer_nonces)}",
            "96-BIT NONCE",
            "cyan",
        )

    st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)

    col_sess, col_actions = st.columns([1.3, 1.0], gap="large")
    with col_sess:
        token_digest = SessionManager._hash_token(st.session_state.session_token)[:16]
        created_str = datetime.fromtimestamp(active_session.created_at).strftime("%Y-%m-%d %H:%M:%S")
        st.markdown(
            f"""
            <div class="aegis-panel">
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.75rem;">
                    <h4 style="margin:0;">Active Session Context</h4>
                    {render_badge("KEY SEPARATED (HKDF)", "blue")}
                </div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Authenticated Identity</span><span class="crypto-spec-val">{active_session.username}</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Session Digest ID</span><span class="crypto-spec-val">{token_digest}...</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Issued At</span><span class="crypto-spec-val">{created_str}</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Expires At</span><span class="crypto-spec-val">{exp_str} ({ttl_rem}s remaining)</span></div>
                <div class="crypto-spec-row" style="border-bottom:none;"><span class="crypto-spec-key">Ephemeral Secrets (a, b, S, P)</span><span class="crypto-spec-val" style="color:#047857;font-weight:600;">Scrubbed after handshake</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_actions:
        with st.container(border=True):
            st.markdown("#### Quick Workspace Actions")
            if st.button("💬 Open Secure Messaging", key="dash_go_msg", width="stretch"):
                st.session_state.nav_section = "Secure Messaging"
                st.rerun()
            if st.button("🛡️ Inspect Security Center", key="dash_go_sec", width="stretch"):
                st.session_state.nav_section = "Security Center"
                st.rerun()
            if st.button("🔬 Open Research & Evaluation", key="dash_go_res", width="stretch"):
                st.session_state.nav_section = "Research & Evaluation"
                st.rerun()
            if st.button("🚪 Terminate Session & Logout", key="dash_logout", width="stretch"):
                _perform_logout()
                st.rerun()

    st.markdown("#### Recent Authentication & Session Activity")
    events = audit_log.list_events()[:10]
    if events:
        st.dataframe(pd.DataFrame(events), width="stretch", hide_index=True)
    else:
        st.info("No activity events recorded yet.")


# ==============================================================================
# VIEW 3: SECURE MESSAGING WORKSPACE
# ==============================================================================
def render_secure_messaging() -> None:
    if not active_session or not st.session_state.client_instance:
        st.warning("Authentication required to access the encrypted messaging channel.")
        return

    client: SRPClient = st.session_state.client_instance
    token: str = st.session_state.session_token

    render_page_header(
        "Secure Messaging Channel",
        "End-to-end authenticated encryption using HKDF-SHA256 derived AES-GCM-256 keys and unique 96-bit nonces.",
        "AEAD PROTECTED",
        "emerald",
    )

    col_compose, col_verify = st.columns([1.1, 1.0], gap="large")

    with col_compose:
        with st.form("compose_msg_form", clear_on_submit=True):
            st.markdown("#### Compose & Transmit Encrypted Message")
            direction = st.selectbox(
                "Channel Direction",
                ["Client -> Server (AEAD)", "Server -> Client (AEAD)"],
            )
            aad_ctx = st.text_input("Associated Authenticated Data (AAD)", value=active_session.username)
            plaintext_input = st.text_area(
                "Message Plaintext",
                placeholder="Type confidential payload to encrypt with AES-GCM-256...",
                height=105,
            )
            send_clicked = st.form_submit_button("🔒 Encrypt & Send Payload", width="stretch")

            if send_clicked:
                if not plaintext_input:
                    st.error("Please enter a message before sending.")
                else:
                    aad_bytes = aad_ctx.encode("utf-8")
                    ts = datetime.now().strftime("%H:%M:%S")
                    msg_id = len(st.session_state.messages) + 1
                    try:
                        if direction.startswith("Client -> Server"):
                            enc = client.encrypt_session_message(plaintext_input, aad=aad_bytes)
                            dec = session_manager.decrypt_protected_message(
                                token, enc["nonce_hex"], enc["ciphertext_hex"], aad=aad_bytes
                            )
                            dir_label = f"{active_session.username} -> Server"
                        else:
                            enc = session_manager.encrypt_protected_message(token, plaintext_input, aad=aad_bytes)
                            dec = client.decrypt_session_message(
                                enc["nonce_hex"], enc["ciphertext_hex"], aad=aad_bytes
                            )
                            dir_label = f"Server -> {active_session.username}"

                        st.session_state.last_enc_payload = {
                            "direction": dir_label,
                            "nonce_hex": enc["nonce_hex"],
                            "ciphertext_hex": enc["ciphertext_hex"],
                            "aad_bytes": aad_bytes,
                        }
                        st.session_state.messages.insert(
                            0,
                            {
                                "id": msg_id,
                                "direction": dir_label,
                                "timestamp": ts,
                                "plaintext": dec,
                                "nonce_hex": enc["nonce_hex"],
                                "ciphertext_hex": enc["ciphertext_hex"],
                                "status": "VERIFIED & DECRYPTED",
                                "tone": "emerald",
                            },
                        )
                        audit_log.record(
                            "AEAD_MESSAGE",
                            active_session.username,
                            "VERIFIED",
                            f"{dir_label} message #{msg_id} encrypted & verified with 96-bit nonce.",
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Encrypted transmission failed: {exc}")

    with col_verify:
        with st.container(border=True):
            st.markdown("#### AEAD Integrity & Replay Verification")
            st.caption("Test genuine AES-GCM-256 authentication tag verification and 96-bit nonce-reuse defense.")

            last_p = st.session_state.last_enc_payload
            if last_p:
                st.code(
                    f"Nonce (96-bit): {last_p['nonce_hex']}\nCiphertext+Tag: {last_p['ciphertext_hex'][:48]}...",
                    language="text",
                    wrap_lines=True,
                )
                if st.button("🔁 Replay Last Nonce (Verify Rejection)", key="msg_replay_test", width="stretch"):
                    try:
                        if last_p["direction"].endswith("Server"):
                            session_manager.decrypt_protected_message(
                                token, last_p["nonce_hex"], last_p["ciphertext_hex"], aad=last_p["aad_bytes"]
                            )
                        else:
                            client.decrypt_session_message(
                                last_p["nonce_hex"], last_p["ciphertext_hex"], aad=last_p["aad_bytes"]
                            )
                    except ValueError as exc:
                        msg_id = len(st.session_state.messages) + 1
                        st.session_state.messages.insert(
                            0,
                            {
                                "id": msg_id,
                                "direction": "Replay Probe -> Receiver",
                                "timestamp": datetime.now().strftime("%H:%M:%S"),
                                "plaintext": "",
                                "nonce_hex": last_p["nonce_hex"],
                                "ciphertext_hex": last_p["ciphertext_hex"],
                                "status": "NONCE REUSE REJECTED",
                                "tone": "crimson",
                            },
                        )
                        audit_log.record("NONCE_REUSE_BLOCKED", active_session.username, "BLOCKED", str(exc))
                        st.rerun()

                if st.button("⚡ Tamper Ciphertext Bit (Verify InvalidTag)", key="msg_tamper_test", width="stretch"):
                    # Encrypt a fresh probe with an unseen 96-bit nonce so AES-GCM tag check runs before nonce-reuse check
                    if last_p["direction"].endswith("Server"):
                        probe = client.encrypt_session_message("AEAD Integrity Probe", aad=last_p["aad_bytes"])
                    else:
                        probe = session_manager.encrypt_protected_message(token, "AEAD Integrity Probe", aad=last_p["aad_bytes"])
                    ct_mut = bytearray(bytes.fromhex(probe["ciphertext_hex"]))
                    ct_mut[0] ^= 0xFF
                    tampered_hex = bytes(ct_mut).hex()
                    try:
                        if last_p["direction"].endswith("Server"):
                            session_manager.decrypt_protected_message(
                                token, probe["nonce_hex"], tampered_hex, aad=last_p["aad_bytes"]
                            )
                        else:
                            client.decrypt_session_message(
                                probe["nonce_hex"], tampered_hex, aad=last_p["aad_bytes"]
                            )
                    except Exception as exc:
                        msg_id = len(st.session_state.messages) + 1
                        st.session_state.messages.insert(
                            0,
                            {
                                "id": msg_id,
                                "direction": "Tampered Wire -> Receiver",
                                "timestamp": datetime.now().strftime("%H:%M:%S"),
                                "plaintext": "",
                                "nonce_hex": probe["nonce_hex"],
                                "ciphertext_hex": tampered_hex,
                                "status": f"REJECTED ({type(exc).__name__})",
                                "tone": "crimson",
                            },
                        )
                        audit_log.record(
                            "AEAD_TAMPER_REJECTED",
                            active_session.username,
                            "BLOCKED",
                            f"Tampered ciphertext rejected with {type(exc).__name__}.",
                        )
                        st.rerun()
            else:
                st.info("Send a message on the left to inspect its ciphertext or test tamper/replay defenses.")

            with st.expander("Manual Payload Decryption Tool", expanded=False):
                m_nonce = st.text_input("Nonce Hex (24 hex chars / 12 bytes)", key="manual_nonce")
                m_ct = st.text_input("Ciphertext+Tag Hex", key="manual_ct")
                m_aad = st.text_input("AAD Context", value=active_session.username, key="manual_aad")
                if st.button("Decrypt Payload", key="manual_decrypt_btn", width="stretch"):
                    try:
                        plain = session_manager.decrypt_protected_message(
                            token, m_nonce.strip(), m_ct.strip(), aad=m_aad.encode("utf-8")
                        )
                        st.success(f"Decrypted: {plain}")
                    except Exception as exc:
                        st.error(f"Decryption rejected ({type(exc).__name__}): {exc}")

    st.markdown("#### Encrypted Message Ledger")
    if st.session_state.messages:
        for item in st.session_state.messages:
            render_message_card(
                msg_id=item["id"],
                direction=item["direction"],
                timestamp=item["timestamp"],
                plaintext=item["plaintext"],
                nonce_hex=item["nonce_hex"],
                ciphertext_hex=item["ciphertext_hex"],
                status=item["status"],
                tone=item["tone"],
            )
    else:
        st.info("No messages transmitted in this session yet.")


# ==============================================================================
# VIEW 4: SECURITY CENTER
# ==============================================================================
def render_security_center() -> None:
    if not active_session:
        st.warning("Authentication required to access Security Center.")
        return

    render_page_header(
        "Security Center",
        "Real-time session telemetry, rate-limiting controls, authentication audit events, and cryptographic posture.",
        "MONITORING ACTIVE",
        "blue",
    )

    sessions_list = session_manager.get_active_sessions_summary()
    rl_all = rate_limiter.get_status()
    rl_me = rate_limiter.get_status(active_session.username)
    events = audit_log.list_events()
    denied_count = sum(1 for e in events if e["status"] in ("DENIED", "BLOCKED", "LOCKED", "REJECTED"))

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Active Sessions", str(len(sessions_list)), "Tracked by Session Manager", "SHA-256 ID", "emerald")
    with c2:
        ttl_rem = max(0, int(active_session.expires_at - time.time()))
        render_kpi_card("Current Session TTL", f"{ttl_rem}s", f"Window: {int(active_session.expires_at - active_session.created_at)}s", "AUTO-EXPIRE", "cyan")
    with c3:
        render_kpi_card("Rate Limit Status", f"{rl_me['failed_attempts']} / {rl_me['max_attempts']}", f"Global locked: {rl_all['locked_count']}", "CLEAR" if not rl_me["locked"] else "LOCKED", "blue")
    with c4:
        render_kpi_card("Security Alerts", str(denied_count), f"Total audit events: {len(events)}", "AUDITED", "amber" if denied_count else "emerald")

    st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)

    col_s1, col_s2 = st.columns([1.15, 1.0], gap="large")
    with col_s1:
        st.markdown("#### Active Session Management")
        if sessions_list:
            df_sess = pd.DataFrame(sessions_list)[
                ["session_id", "username", "ttl_remaining_s", "messages_sent", "messages_received"]
            ]
            st.dataframe(df_sess, width="stretch", hide_index=True)
        else:
            st.info("No active sessions.")

        total_ttl = max(1.0, active_session.expires_at - active_session.created_at)
        ttl_ratio = max(0.0, min(1.0, (active_session.expires_at - time.time()) / total_ttl))
        st.progress(ttl_ratio, text=f"Current session TTL remaining: {int(ttl_ratio * 100)}%")

        if st.button("🚪 Revoke Current Session", key="sec_revoke_btn", width="stretch"):
            _perform_logout()
            st.rerun()
        if st.button("🔄 Reset Rate-Limiter Counters", key="sec_reset_rl_btn", width="stretch"):
            rate_limiter.reset()
            audit_log.record("RATE_LIMIT_RESET", active_session.username, "INFO", "Rate-limiter counters cleared.")
            st.rerun()

    with col_s2:
        st.markdown(
            f"""
            <div class="aegis-panel">
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.65rem;">
                    <h4 style="margin:0;">Cryptographic Configuration</h4>
                    {render_badge("HARDENED", "emerald")}
                </div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Protocol</span><span class="crypto-spec-val">SRP-6a (RFC 5054 / RFC 2945)</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Modulus N</span><span class="crypto-spec-val">2048-bit Safe Prime (N = 2q + 1)</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Generator g</span><span class="crypto-spec-val">2 (Full-Order Primitive Root)</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Hash / KDF</span><span class="crypto-spec-val">SHA-256 / HKDF-SHA256</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Session Cipher</span><span class="crypto-spec-val">AES-GCM-256 (96-bit Unique Nonce)</span></div>
                <div class="crypto-spec-row"><span class="crypto-spec-key">Proof Check</span><span class="crypto-spec-val">Constant-Time Digest</span></div>
                <div class="crypto-spec-row" style="border-bottom:none;"><span class="crypto-spec-key">Rate Limiter</span><span class="crypto-spec-val">{rl_all['max_attempts']} failures / {int(rl_all['window_seconds'])}s</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("#### Authentication Events & Security Alerts")
    filter_choice = st.selectbox(
        "Filter Events",
        ["All Events", "Security Alerts (Denied / Blocked / Locked)", "Successful Auth & Messaging"],
        key="sec_event_filter",
    )
    filtered = events
    if filter_choice.startswith("Security Alerts"):
        filtered = [e for e in events if e["status"] in ("DENIED", "BLOCKED", "LOCKED", "REJECTED")]
    elif filter_choice.startswith("Successful"):
        filtered = [e for e in events if e["status"] in ("SUCCESS", "VERIFIED")]

    if filtered:
        st.dataframe(pd.DataFrame(filtered), width="stretch", hide_index=True)
    else:
        st.info("No matching events recorded.")


# ==============================================================================
# VIEW 5: RESEARCH & EVALUATION
# ==============================================================================
def render_research_and_evaluation() -> None:
    render_page_header(
        "Research & Evaluation",
        "Cryptographic handshake inspection, 12-scenario attack validation, empirical benchmarks, and audit reports.",
        "EVALUATION MODULE",
        "cyan",
    )

    r_tabs = st.tabs([
        "🔍 Handshake & Protocol",
        "⚔️ Attack Simulation Lab (12)",
        "📊 Performance Benchmarks",
        "📑 Audit & Research Docs",
    ])

    with r_tabs[0]:
        st.markdown("#### Latest Authenticated Handshake Trace")
        if st.session_state.last_handshake_trace:
            for item in st.session_state.last_handshake_trace:
                st.markdown(
                    f"""
                    <div class="msg-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;">
                            <strong style="color:#0F172A;">{item['step']}</strong>
                            {render_badge(item['direction'], "blue")}
                        </div>
                        <div style="color:#334155;font-size:0.88rem;margin-top:0.35rem;">{item['detail']}</div>
                        <div class="msg-wire">{item['wire']}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("Sign in through the Authentication Portal to capture a live SRP-6a handshake trace.")

        with st.expander("RFC 5054 Protocol Parameters & Architecture", expanded=False):
            st.code(
                f"Group: RFC 5054 Appendix A.3 2048-bit Safe Prime (N.bit_length() = {params.N.bit_length()})\n"
                f"Generator g = {params.g}\n"
                f"Multiplier k = H(PAD(N) | PAD(g)) = {hex(params.k)[:40]}...\n"
                "Registration: x = H(s | H(I | ':' | P)), v = g^x mod N\n"
                "Shared Secret: S_c = (B - k*g^x)^(a + u*x) mod N == (A * v^u)^b mod N = S_s\n"
                "Mutual Evidence: M1 = H(H(N)^H(g) | H(I) | s | A | B | K), M2 = H(A | M1 | K)\n"
                "AEAD Key: HKDF-SHA256(ikm=K, salt=s, info=b'srp6a-aes-gcm-256')",
                language="text",
            )

    with r_tabs[1]:
        st.markdown("#### 12-Scenario Security Validation Suite")
        st.caption("Executes real protocol, database, session, and AEAD attacks against the SRP-6a backend.")
        if st.button("⚔️ Run All 12 Attack Scenarios", key="res_run_attacks", width="stretch"):
            with st.spinner("Running 12 adversarial validation scenarios..."):
                st.session_state.attack_suite_results = attack_sim.run_all_scenarios(
                    username="alice_crypto",
                    strong_password="ZeroKnowledge2026!",
                    weak_user="bob_weak",
                )
                audit_log.record("ATTACK_SUITE_RUN", st.session_state.authenticated_user or "evaluator", "INFO", "Executed 12-scenario security validation suite.")

        if st.session_state.attack_suite_results:
            res_list = st.session_state.attack_suite_results
            pass_n = sum(1 for r in res_list if r["status"] == "PASS")
            st.success(f"Validation Complete: {pass_n}/{len(res_list)} scenarios behaved according to specification.")
            df_att = pd.DataFrame(res_list)[
                ["scenario_id", "attack_type", "attack_objective", "expected_result", "actual_result", "evidence", "status"]
            ]
            st.dataframe(df_att, width="stretch", hide_index=True)

        st.divider()
        st.markdown("#### Offline Dictionary Experiment (Stolen-Verifier Reality Check)")
        users = [u["username"] for u in db.dump_database()]
        if users:
            target = st.selectbox("Select Compromised Verifier Target", users, key="res_dict_target")
            if st.button("🔨 Run Offline Dictionary Test on Verifier", key="res_dict_btn", width="stretch"):
                with st.spinner("Testing candidate verifiers v' = g^x' mod N..."):
                    d_res = attack_sim.simulate_stolen_db_offline_dictionary_attack(target)
                if d_res.get("cracked"):
                    st.warning(
                        f"Recovered weak password offline in {d_res['attempts']} guess(es) "
                        f"({d_res['avg_ms_per_guess']} ms/guess, {d_res['guesses_per_second']} guesses/s in Python)."
                    )
                else:
                    st.success(
                        f"Not recovered across {d_res['attempts']} wordlist entries "
                        f"({d_res['avg_ms_per_guess']} ms/guess, {d_res['guesses_per_second']} guesses/s in Python)."
                    )
                st.caption(d_res["security_analysis"])

    with r_tabs[2]:
        st.markdown("#### Empirical Performance Benchmarks (Local CPU)")
        st.caption("Measures genuine repeated trials (>= 40). Local HMAC check is CPU-only, not a real-world OAuth network measurement.")
        trials = st.slider("Benchmark Trials per Scheme", min_value=40, max_value=100, value=40, step=10, key="res_trials")
        if st.button("🚀 Run Comparative Benchmarks", key="res_run_bench", width="stretch"):
            with st.spinner(f"Executing {trials} trials per scheme..."):
                bm = AuthBenchmark(trials=trials)
                st.session_state.bench_results = bm.run_full_comparison()
                audit_log.record("BENCHMARK_RUN", st.session_state.authenticated_user or "evaluator", "INFO", f"Completed {trials}-trial benchmark run.")

        if st.session_state.bench_results:
            bm_list = st.session_state.bench_results
            df_bm = pd.DataFrame(bm_list)
            srp_row = df_bm[df_bm["scheme"].str.startswith("SRP-6a")].iloc[0]

            b1, b2, b3, b4 = st.columns(4)
            with b1:
                render_kpi_card("SRP-6a Mean CPU", f"{srp_row['avg_latency_ms']} ms", f"Median: {srp_row['median_latency_ms']} ms")
            with b2:
                render_kpi_card("SRP-6a P95 / Stdev", f"{srp_row['p95_latency_ms']} ms", f"Stdev: {srp_row['stdev_latency_ms']} ms")
            with b3:
                render_kpi_card("Client / Server", f"{srp_row['client_calc_ms']} / {srp_row['server_calc_ms']} ms", f"Reg: {srp_row['registration_ms']} ms")
            with b4:
                render_kpi_card("AES-GCM-256", f"{srp_row['aes_gcm_encrypt_ms']} ms", f"Decrypt: {srp_row['aes_gcm_decrypt_ms']} ms")

            st.dataframe(
                df_bm[["scheme", "trials", "avg_latency_ms", "median_latency_ms", "stdev_latency_ms", "min_latency_ms", "max_latency_ms", "p95_latency_ms", "mutual_auth", "measurement_scope"]],
                width="stretch",
                hide_index=True,
            )
            st.bar_chart(df_bm.set_index("scheme")["avg_latency_ms"])

            dl1, dl2 = st.columns(2)
            dl1.download_button("⬇️ Download CSV", data=df_bm.to_csv(index=False), file_name="benchmark_results.csv", mime="text/csv", width="stretch")
            dl2.download_button("⬇️ Download JSON", data=json.dumps(bm_list, indent=2), file_name="benchmark_results.json", mime="application/json", width="stretch")

    with r_tabs[3]:
        st.markdown("#### Research Documentation & Audited Findings")
        doc_files = [
            "docs/RESEARCH_PAPER.md",
            "docs/PAPER_TRACEABILITY_AND_CORRECTIONS.md",
            "docs/SECURITY_AUDIT_AND_ATTACK_REPORT.md",
            "docs/BENCHMARK_AND_VALIDATION_REPORT.md",
            "docs/ARCHITECTURE_AND_PROTOCOL.md",
        ]
        available_docs = [p for p in doc_files if os.path.exists(p)]
        if available_docs:
            selected_doc = st.selectbox("Select Document to Inspect", available_docs, key="res_doc_select")
            with open(selected_doc, "r", encoding="utf-8") as f:
                st.markdown(f.read())
        else:
            st.info("Documentation files are stored under `docs/`.")


# ==============================================================================
# VIEW 6: ADMIN / RESEARCH CONSOLE
# ==============================================================================
def render_admin_console() -> None:
    render_page_header(
        "Admin & Research Console",
        "Inspect verifier database records, experiment artifacts, active sessions, and system activity logs.",
        "SANITIZED VIEW (NO SECRETS EXPOSED)",
        "amber",
    )

    dump = db.dump_database()
    sessions_list = session_manager.get_active_sessions_summary()
    events = audit_log.list_events()

    a1, a2, a3 = st.columns(3)
    with a1:
        render_kpi_card("Stored Verifier Records", str(len(dump)), "Plaintext passwords stored: 0", "VERIFIER ONLY", "emerald")
    with a2:
        render_kpi_card("Active Sessions", str(len(sessions_list)), "Tokens stored as SHA-256 digests", "NO RAW TOKENS", "blue")
    with a3:
        render_kpi_card("Audit Log Entries", str(len(events)), "Real-time operational telemetry", "LIVE", "cyan")

    st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)

    c_adm1, c_adm2 = st.columns([1.45, 1.0], gap="large")
    with c_adm1:
        st.markdown("#### Registered Users & Verifier Records")
        show_full_hex = st.checkbox("Show full 2048-bit public verifier hex", value=False, key="adm_full_hex")
        if dump:
            rows_safe = []
            for r in dump:
                rows_safe.append(
                    {
                        "id": r["id"],
                        "username": r["username"],
                        "salt_hex": r["salt_hex"],
                        "verifier_hex": r["verifier_hex"] if show_full_hex else f"{r['verifier_hex'][:36]}... ({len(r['verifier_hex']) * 4}-bit)",
                        "created_at": r["created_at"],
                    }
                )
            st.dataframe(pd.DataFrame(rows_safe), width="stretch", hide_index=True)
        else:
            st.info("No registered users in database.")

    with c_adm2:
        with st.container(border=True):
            st.markdown("#### Administrative Controls")
            if st.button("🔄 Reset Demo Users & Limiter", key="adm_reset_db", width="stretch"):
                if st.session_state.session_token:
                    _perform_logout()
                db.clear_database()
                rate_limiter.reset()
                u1, s1, v1 = SRPClient.generate_registration_bundle("alice_crypto", "ZeroKnowledge2026!")
                db.register_user(u1, s1, v1)
                u2, s2, v2 = SRPClient.generate_registration_bundle("bob_weak", "password")
                db.register_user(u2, s2, v2)
                audit_log.record("ADMIN_DB_RESET", "admin_console", "INFO", "Demo accounts restored and rate limiter reset.")
                st.success("Demo accounts (`alice_crypto`, `bob_weak`) restored.")
                st.rerun()

            if st.button("🧹 Clear Activity Log", key="adm_clear_log", width="stretch"):
                audit_log.clear()
                st.rerun()

            st.markdown("##### Saved Experiment Artifacts")
            if os.path.exists("results_summary.json"):
                with open("results_summary.json", "r", encoding="utf-8") as f:
                    summary_data = json.load(f)
                st.caption(
                    f"`results_summary.json` loaded • Group: `{summary_data['parameters']['group']}` • "
                    f"Attack scenarios: `{len(summary_data['attack_validation_scenarios'])}`"
                )
                with st.expander("Inspect `results_summary.json`", expanded=False):
                    st.json(summary_data)
            else:
                st.caption("Run `python run_experiments_and_output.py` to generate `results_summary.json`.")

    st.markdown("#### System Activity & Security Audit Feed")
    if events:
        st.dataframe(pd.DataFrame(events), width="stretch", hide_index=True)
    else:
        st.info("System activity log is empty.")


# ==============================================================================
# ROUTER
# ==============================================================================
section = st.session_state.nav_section
if section == "Authentication Portal":
    render_auth_portal()
elif section == "Dashboard":
    render_user_dashboard()
elif section == "Secure Messaging":
    render_secure_messaging()
elif section == "Security Center":
    render_security_center()
elif section == "Research & Evaluation":
    render_research_and_evaluation()
elif section == "Admin / Research Console":
    render_admin_console()
else:
    render_auth_portal()
