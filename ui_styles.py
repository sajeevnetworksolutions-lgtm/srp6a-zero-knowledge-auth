"""
AegisSRP Cybersecurity SaaS UI Theme & Reusable Visual Components
Provides dark-navy enterprise styling, KPI cards, status badges,
and secure message cards with strict HTML escaping.
"""

import html
import streamlit as st


def inject_saas_theme() -> None:
    """Inject complete dark-navy cybersecurity SaaS theme over Streamlit defaults."""
    st.markdown(
        """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

    :root {
        --bg-canvas: #060B16;
        --bg-surface: #0D1526;
        --bg-card: #111B30;
        --bg-input: #09101E;
        --border-subtle: rgba(148, 163, 184, 0.18);
        --border-accent: rgba(56, 189, 248, 0.35);
        --text-primary: #F1F5F9;
        --text-secondary: #94A3B8;
        --accent-blue: #3B82F6;
        --accent-cyan: #22D3EE;
    }

    html, body, [class*="css"], .stApp {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
        background-color: var(--bg-canvas) !important;
        color: var(--text-primary) !important;
    }

    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header[data-testid="stHeader"] {
        background: rgba(6, 11, 22, 0.85) !important;
        backdrop-filter: blur(10px);
        border-bottom: 1px solid var(--border-subtle);
    }

    .block-container {
        padding-top: 3.6rem !important;
        padding-bottom: 2.5rem !important;
        max-width: 1340px !important;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #070D1A 0%, #0A1224 100%) !important;
        border-right: 1px solid var(--border-subtle) !important;
    }

    /* Typography & Inline Code */
    h1, h2, h3, h4, h5, h6 {
        color: #F8FAFC !important;
        letter-spacing: -0.015em;
    }
    p, li, span, label, .stMarkdown {
        color: #CBD5E1;
    }
    .stCaption, [data-testid="stCaptionContainer"] {
        color: #94A3B8 !important;
    }
    code, pre {
        font-family: 'JetBrains Mono', 'Consolas', monospace !important;
    }
    p code, li code, .stCaption code {
        background-color: #131E35 !important;
        color: #38BDF8 !important;
        border: 1px solid rgba(56, 189, 248, 0.25) !important;
        padding: 0.12rem 0.38rem !important;
        border-radius: 5px !important;
    }

    /* Code blocks & JSON */
    [data-testid="stCode"], pre {
        background-color: #080E1B !important;
        color: #E2E8F0 !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 10px !important;
    }

    /* Bordered Native Containers styled as SaaS Panels */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: linear-gradient(160deg, #0F172A 0%, #0B1222 100%) !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 14px !important;
        padding: 1rem 1.1rem !important;
        box-sizing: border-box !important;
        overflow: hidden !important;
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32);
    }

    /* Inputs & Forms */
    div[data-testid="stForm"] {
        background: var(--bg-surface) !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 14px !important;
        padding: 1.35rem !important;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
    }
    input, textarea, div[data-baseweb="input"] > div, div[data-baseweb="select"] > div {
        background-color: var(--bg-input) !important;
        color: #F8FAFC !important;
        border-color: rgba(148, 163, 184, 0.24) !important;
        border-radius: 8px !important;
    }
    input:focus, textarea:focus {
        border-color: var(--accent-cyan) !important;
        box-shadow: 0 0 0 1px var(--accent-cyan) !important;
    }
    div[data-baseweb="input"] button {
        background-color: transparent !important;
        color: #94A3B8 !important;
    }

    /* Primary & Secondary Buttons */
    .stButton > button, div[data-testid="stFormSubmitButton"] > button, .stDownloadButton > button {
        border-radius: 9px !important;
        font-weight: 600 !important;
        font-size: 0.86rem !important;
        padding: 0.52rem 0.9rem !important;
        min-height: 2.45rem !important;
        line-height: 1.25 !important;
        transition: all 0.18s ease !important;
        border: 1px solid rgba(56, 189, 248, 0.28) !important;
        background: linear-gradient(135deg, #1E3A8A 0%, #0E7490 100%) !important;
        color: #FFFFFF !important;
        box-shadow: 0 4px 14px rgba(14, 116, 144, 0.22);
        white-space: normal !important;
        word-break: normal !important;
    }
    .stButton > button:hover, div[data-testid="stFormSubmitButton"] > button:hover {
        transform: translateY(-1px);
        border-color: var(--accent-cyan) !important;
        box-shadow: 0 6px 20px rgba(34, 211, 238, 0.28) !important;
    }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.45rem;
        background-color: #0B1222;
        padding: 0.35rem;
        border-radius: 10px;
        border: 1px solid var(--border-subtle);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 8px !important;
        color: #94A3B8 !important;
        font-weight: 600 !important;
        padding: 0.45rem 0.95rem !important;
    }
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, rgba(59, 130, 246, 0.24), rgba(6, 182, 212, 0.2)) !important;
        color: #38BDF8 !important;
        border: 1px solid rgba(56, 189, 248, 0.35) !important;
    }
    .stTabs [data-baseweb="tab-highlight"] {
        display: none;
    }

    /* Expanders */
    details, div[data-testid="stExpander"] {
        background-color: var(--bg-surface) !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 10px !important;
    }

    /* Custom SaaS Panels & KPI Cards */
    .aegis-panel {
        background: linear-gradient(160deg, #0F172A 0%, #0B1222 100%);
        border: 1px solid var(--border-subtle);
        border-radius: 14px;
        padding: 1.2rem 1.25rem;
        margin-bottom: 1rem;
        box-sizing: border-box;
        overflow: hidden;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
    }
    .aegis-hero-card {
        background: radial-gradient(circle at top right, rgba(34, 211, 238, 0.12), transparent 55%),
                    linear-gradient(155deg, #0F172A 0%, #09101E 100%);
        border: 1px solid var(--border-accent);
        border-radius: 16px;
        padding: 1.65rem;
        margin-bottom: 1rem;
        box-sizing: border-box;
        box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
    }
    .aegis-kpi {
        background: linear-gradient(160deg, #111B30 0%, #0B1222 100%);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 0.9rem 0.95rem;
        height: 100%;
        box-sizing: border-box;
        overflow: hidden;
        transition: border-color 0.18s ease;
    }
    .aegis-kpi:hover {
        border-color: var(--border-accent);
    }
    .aegis-kpi-label {
        font-size: 0.69rem;
        text-transform: uppercase;
        letter-spacing: 0.035em;
        color: #94A3B8;
        font-weight: 600;
        display: block;
        margin-bottom: 0.35rem;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }
    .aegis-kpi-val {
        font-size: 1.18rem;
        font-weight: 700;
        color: #F8FAFC;
        line-height: 1.25;
        word-break: normal;
        overflow-wrap: break-word;
    }
    .aegis-kpi-sub {
        font-size: 0.77rem;
        color: #64748B;
        margin-top: 0.3rem;
        margin-bottom: 0.45rem;
        word-break: normal;
    }

    /* Status Badges */
    .aegis-badge {
        display: inline-flex;
        align-items: center;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.68rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        white-space: nowrap;
    }
    .badge-emerald { background: rgba(16, 185, 129, 0.14); color: #34D399; border: 1px solid rgba(16, 185, 129, 0.35); }
    .badge-blue    { background: rgba(59, 130, 246, 0.16); color: #60A5FA; border: 1px solid rgba(59, 130, 246, 0.35); }
    .badge-cyan    { background: rgba(34, 211, 238, 0.14); color: #22D3EE; border: 1px solid rgba(34, 211, 238, 0.35); }
    .badge-amber   { background: rgba(245, 158, 11, 0.15); color: #FBBF24; border: 1px solid rgba(245, 158, 11, 0.35); }
    .badge-crimson { background: rgba(239, 68, 68, 0.15); color: #F87171; border: 1px solid rgba(239, 68, 68, 0.35); }

    /* Encrypted Message & Wire Cards */
    .msg-card {
        background: #0D1628;
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .msg-plaintext {
        background: rgba(16, 185, 129, 0.08);
        border-left: 3px solid #10B981;
        padding: 0.65rem 0.85rem;
        border-radius: 6px;
        color: #ECFEFF;
        font-size: 0.94rem;
        margin: 0.5rem 0;
    }
    .msg-wire {
        background: #060A13;
        border: 1px solid rgba(56, 189, 248, 0.18);
        border-radius: 6px;
        padding: 0.6rem 0.8rem;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.76rem;
        color: #38BDF8;
        word-break: break-all;
        margin-top: 0.45rem;
    }
    .crypto-spec-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.35rem 0.75rem;
        padding: 0.5rem 0;
        border-bottom: 1px solid rgba(148, 163, 184, 0.1);
        font-size: 0.85rem;
    }
    .crypto-spec-key { color: #94A3B8; font-weight: 500; }
    .crypto-spec-val { color: #E2E8F0; font-family: 'JetBrains Mono', monospace; font-size: 0.79rem; }
</style>
""",
        unsafe_allow_html=True,
    )


def render_badge(text: str, tone: str = "blue") -> str:
    """Return an HTML status pill badge safely escaped."""
    safe_text = html.escape(text)
    tone_cls = {
        "emerald": "badge-emerald",
        "blue": "badge-blue",
        "cyan": "badge-cyan",
        "amber": "badge-amber",
        "crimson": "badge-crimson",
    }.get(tone, "badge-blue")
    return f"<span class='aegis-badge {tone_cls}'>{safe_text}</span>"


def render_kpi_card(label: str, value: str, sublabel: str = "", badge_text: str = "", badge_tone: str = "cyan") -> None:
    """Render a clean cybersecurity SaaS KPI card with overflow-safe stacked badge."""
    badge_html = f"<div>{render_badge(badge_text, badge_tone)}</div>" if badge_text else ""
    st.markdown(
        f"""
        <div class="aegis-kpi">
            <span class="aegis-kpi-label">{html.escape(label)}</span>
            <div class="aegis-kpi-val">{html.escape(value)}</div>
            <div class="aegis-kpi-sub">{html.escape(sublabel)}</div>
            {badge_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str, badge_text: str = "", badge_tone: str = "cyan") -> None:
    """Render a consistent top bar for each workspace screen."""
    badge_html = render_badge(badge_text, badge_tone) if badge_text else ""
    st.markdown(
        f"""
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:0.75rem;margin-bottom:1.2rem;padding-bottom:0.85rem;border-bottom:1px solid rgba(148,163,184,0.14);">
            <div>
                <div style="font-size:1.52rem;font-weight:700;color:#F8FAFC;line-height:1.25;">{html.escape(title)}</div>
                <div style="font-size:0.9rem;color:#94A3B8;margin-top:0.25rem;">{html.escape(subtitle)}</div>
            </div>
            <div style="padding-top:0.15rem;">{badge_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_message_card(
    msg_id: int,
    direction: str,
    timestamp: str,
    plaintext: str,
    nonce_hex: str,
    ciphertext_hex: str,
    status: str,
    tone: str = "emerald",
) -> None:
    """Render a clear visual separation between decrypted plaintext and AES-GCM wire payload."""
    badge_html = render_badge(status, tone)
    pt_block = (
        f"<div class='msg-plaintext'><strong>Plaintext:</strong> {html.escape(plaintext)}</div>"
        if plaintext
        else "<div class='msg-plaintext' style='border-left-color:#EF4444;background:rgba(239,68,68,0.08);color:#FCA5A5;'><strong>Decryption Blocked:</strong> Payload rejected by AES-GCM / nonce-reuse check.</div>"
    )
    st.markdown(
        f"""
        <div class="msg-card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
                <div>
                    <strong style="color:#E2E8F0;">#{msg_id} &bull; {html.escape(direction)}</strong>
                    <span style="color:#64748B;font-size:0.8rem;margin-left:0.5rem;">{html.escape(timestamp)}</span>
                </div>
                {badge_html}
            </div>
            {pt_block}
            <div class="msg-wire">
                <div><strong>96-bit Nonce:</strong> {html.escape(nonce_hex)}</div>
                <div style="margin-top:0.25rem;"><strong>AES-GCM-256 Ciphertext + Tag:</strong> {html.escape(ciphertext_hex)}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
