"""
AegisSRP Cybersecurity SaaS UI Theme & Reusable Visual Components
Provides clean light-mode enterprise styling, KPI cards, status badges,
and secure message cards with strict HTML escaping.
"""

import html
import streamlit as st


def inject_saas_theme() -> None:
    """Inject complete Light-Mode-Only cybersecurity SaaS theme over Streamlit defaults."""
    st.markdown(
        """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

    :root {
        color-scheme: light !important;
        --bg-canvas: #F8FAFC;
        --bg-surface: #FFFFFF;
        --bg-card: #FFFFFF;
        --bg-subtle: #F1F5F9;
        --bg-input: #FFFFFF;
        --border-subtle: #E2E8F0;
        --border-strong: #CBD5E1;
        --border-accent: rgba(37, 99, 235, 0.28);
        --text-primary: #0F172A;
        --text-secondary: #475569;
        --accent-blue: #2563EB;
        --accent-cyan: #0284C7;
    }

    html, body, [class*="css"], .stApp {
        color-scheme: light !important;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
        background-color: var(--bg-canvas) !important;
        color: var(--text-primary) !important;
    }

    /* Enforce Light Mode Only: hide Streamlit menu & settings theme switcher */
    #MainMenu, [data-testid="stMainMenu"], footer {
        display: none !important;
        visibility: hidden !important;
    }
    header[data-testid="stHeader"] {
        background: rgba(248, 250, 252, 0.92) !important;
        backdrop-filter: blur(10px);
        border-bottom: 1px solid var(--border-subtle);
    }

    .block-container {
        padding-top: 3.4rem !important;
        padding-bottom: 2.5rem !important;
        max-width: 1340px !important;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #FFFFFF 0%, #F1F5F9 100%) !important;
        border-right: 1px solid var(--border-subtle) !important;
    }
    section[data-testid="stSidebar"] * {
        color: var(--text-primary);
    }

    /* Typography & Inline Code */
    h1, h2, h3, h4, h5, h6 {
        color: #0F172A !important;
        letter-spacing: -0.015em;
    }
    p, li, span, label, .stMarkdown, div[data-testid="stMarkdownContainer"] {
        color: #334155;
    }
    .stCaption, [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {
        color: #475569 !important;
    }
    code, pre {
        font-family: 'JetBrains Mono', 'Consolas', monospace !important;
    }
    p code, li code, .stCaption code {
        background-color: #EFF6FF !important;
        color: #1D4ED8 !important;
        border: 1px solid rgba(37, 99, 235, 0.22) !important;
        padding: 0.12rem 0.38rem !important;
        border-radius: 5px !important;
    }

    /* Code blocks & JSON */
    [data-testid="stCode"], pre {
        background-color: #F1F5F9 !important;
        color: #0F172A !important;
        border: 1px solid var(--border-strong) !important;
        border-radius: 10px !important;
    }

    /* Bordered Native Containers styled as Clean Light Cards */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: #FFFFFF !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 14px !important;
        padding: 1rem 1.1rem !important;
        box-sizing: border-box !important;
        overflow: hidden !important;
        box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
    }

    /* Inputs & Forms */
    div[data-testid="stForm"] {
        background: #FFFFFF !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 14px !important;
        padding: 1.35rem !important;
        box-shadow: 0 6px 22px rgba(15, 23, 42, 0.06);
    }
    input, textarea,
    div[data-baseweb="input"] > div,
    div[data-baseweb="textarea"] > div,
    div[data-baseweb="select"] > div {
        background-color: #FFFFFF !important;
        color: #0F172A !important;
        border-color: var(--border-strong) !important;
        border-radius: 8px !important;
    }
    div[data-baseweb="popover"] ul,
    div[data-baseweb="menu"] {
        background-color: #FFFFFF !important;
        color: #0F172A !important;
        border: 1px solid var(--border-subtle) !important;
    }
    input::placeholder, textarea::placeholder {
        color: #94A3B8 !important;
    }
    input:focus, textarea:focus {
        border-color: var(--accent-blue) !important;
        box-shadow: 0 0 0 1px var(--accent-blue) !important;
    }
    div[data-baseweb="input"] button {
        background-color: transparent !important;
        color: #475569 !important;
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
        border: 1px solid #1D4ED8 !important;
        background: linear-gradient(135deg, #2563EB 0%, #0284C7 100%) !important;
        color: #FFFFFF !important;
        box-shadow: 0 4px 12px rgba(37, 99, 235, 0.22);
        white-space: normal !important;
        word-break: normal !important;
    }
    .stButton > button *, div[data-testid="stFormSubmitButton"] > button *, .stDownloadButton > button * {
        color: #FFFFFF !important;
    }
    .stButton > button:hover, div[data-testid="stFormSubmitButton"] > button:hover, .stDownloadButton > button:hover {
        transform: translateY(-1px);
        background: linear-gradient(135deg, #1D4ED8 0%, #0369A1 100%) !important;
        border-color: #0369A1 !important;
        box-shadow: 0 6px 18px rgba(2, 132, 199, 0.28) !important;
    }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.45rem;
        background-color: #F1F5F9;
        padding: 0.35rem;
        border-radius: 10px;
        border: 1px solid var(--border-subtle);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 8px !important;
        color: #475569 !important;
        font-weight: 600 !important;
        padding: 0.45rem 0.95rem !important;
    }
    .stTabs [aria-selected="true"] {
        background: #FFFFFF !important;
        color: #1D4ED8 !important;
        border: 1px solid rgba(37, 99, 235, 0.30) !important;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.06);
    }
    .stTabs [data-baseweb="tab-highlight"] {
        display: none;
    }

    /* Expanders */
    details, div[data-testid="stExpander"] {
        background-color: #FFFFFF !important;
        border: 1px solid var(--border-subtle) !important;
        border-radius: 10px !important;
    }

    /* Custom SaaS Panels & KPI Cards */
    .aegis-panel {
        background: #FFFFFF;
        border: 1px solid var(--border-subtle);
        border-radius: 14px;
        padding: 1.2rem 1.25rem;
        margin-bottom: 1rem;
        box-sizing: border-box;
        overflow: hidden;
        box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
    }
    .aegis-hero-card {
        background: radial-gradient(circle at top right, rgba(37, 99, 235, 0.08), transparent 55%),
                    linear-gradient(155deg, #FFFFFF 0%, #EFF6FF 100%);
        border: 1px solid var(--border-accent);
        border-radius: 16px;
        padding: 1.65rem;
        margin-bottom: 1rem;
        box-sizing: border-box;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }
    .aegis-kpi {
        background: #FFFFFF;
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 0.9rem 0.95rem;
        height: 100%;
        box-sizing: border-box;
        overflow: hidden;
        box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
        transition: border-color 0.18s ease, box-shadow 0.18s ease;
    }
    .aegis-kpi:hover {
        border-color: var(--border-accent);
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.09);
    }
    .aegis-kpi-label {
        font-size: 0.69rem;
        text-transform: uppercase;
        letter-spacing: 0.035em;
        color: #475569;
        font-weight: 700;
        display: block;
        margin-bottom: 0.35rem;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }
    .aegis-kpi-val {
        font-size: 1.18rem;
        font-weight: 700;
        color: #0F172A;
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

    /* Status Badges (Light Mode High-Contrast) */
    .aegis-badge {
        display: inline-flex;
        align-items: center;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.68rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        white-space: nowrap;
    }
    .badge-emerald { background: #ECFDF5; color: #047857; border: 1px solid #A7F3D0; }
    .badge-blue    { background: #EFF6FF; color: #1D4ED8; border: 1px solid #BFDBFE; }
    .badge-cyan    { background: #ECFEFF; color: #0E7490; border: 1px solid #A5F3FC; }
    .badge-amber   { background: #FFFBEB; color: #B45309; border: 1px solid #FDE68A; }
    .badge-crimson { background: #FEF2F2; color: #B91C1C; border: 1px solid #FECACA; }

    /* Encrypted Message & Wire Cards */
    .msg-card {
        background: #FFFFFF;
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
    }
    .msg-plaintext {
        background: #ECFDF5;
        border-left: 3px solid #10B981;
        padding: 0.65rem 0.85rem;
        border-radius: 6px;
        color: #064E3B;
        font-size: 0.94rem;
        margin: 0.5rem 0;
    }
    .msg-wire {
        background: #F1F5F9;
        border: 1px solid #CBD5E1;
        border-radius: 6px;
        padding: 0.6rem 0.8rem;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.76rem;
        color: #0369A1;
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
        border-bottom: 1px solid #E2E8F0;
        font-size: 0.85rem;
    }
    .crypto-spec-key { color: #475569; font-weight: 500; }
    .crypto-spec-val { color: #0F172A; font-family: 'JetBrains Mono', monospace; font-size: 0.79rem; }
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
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:0.75rem;margin-bottom:1.2rem;padding-bottom:0.85rem;border-bottom:1px solid #E2E8F0;">
            <div>
                <div style="font-size:1.52rem;font-weight:700;color:#0F172A;line-height:1.25;">{html.escape(title)}</div>
                <div style="font-size:0.9rem;color:#475569;margin-top:0.25rem;">{html.escape(subtitle)}</div>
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
        else "<div class='msg-plaintext' style='border-left-color:#EF4444;background:#FEF2F2;color:#991B1B;'><strong>Decryption Blocked:</strong> Payload rejected by AES-GCM / nonce-reuse check.</div>"
    )
    st.markdown(
        f"""
        <div class="msg-card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
                <div>
                    <strong style="color:#0F172A;">#{msg_id} &bull; {html.escape(direction)}</strong>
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
