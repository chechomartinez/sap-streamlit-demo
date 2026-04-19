"""
SAP Risk Analyzer — Streamlit web application.
IntegrityOne · Demo Version

Run:
    streamlit run app.py
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
from typing import Optional

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))

from core import analyzers
from core import risk_engine as re_
from core import column_detector as cd
from core.txt_loader import load_txt_auto
from core.exporter import export_grc_excel
from config import (
    DEMO_MODE, DEMO_MAX_ROWS, DEMO_MAX_CONFLICTS,
    CONTACT_URL, CONTACT_EMAIL,
)

# ── Page config ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="SAP Risk Analyzer — IntegrityOne",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Brand CSS (matches integrity-one.html palette) ────────────────────────────

st.markdown("""
<style>
/* ── Variables ── */
:root {
  --navy:       #0B1F3A;
  --navy-mid:   #152D52;
  --blue:       #1A4A8A;
  --blue-light: #2E6FC4;
  --gold:       #B8902A;
  --gold-light: #D4A843;
  --grey-light: #F0F3F8;
  --grey-mid:   #C8D2E0;
  --text-mid:   #3A4F6A;
  --text-light: #6E85A0;
}

/* ── Sidebar brand strip ── */
[data-testid="stSidebar"] {
  background: var(--navy) !important;
}
[data-testid="stSidebar"] * {
  color: #E8EEF6 !important;
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] a {
  color: var(--gold-light) !important;
}
[data-testid="stSidebar"] hr {
  border-color: rgba(184,144,42,0.3) !important;
}
/* Radio buttons in sidebar */
[data-testid="stSidebar"] label {
  color: #E8EEF6 !important;
}

/* ── Top-of-page title bar accent ── */
[data-testid="stHeader"] {
  background: var(--navy) !important;
}

/* ── Primary button → gold ── */
div.stButton > button[kind="primary"] {
  background: linear-gradient(135deg, var(--gold), var(--gold-light)) !important;
  color: var(--navy) !important;
  font-weight: 700 !important;
  border: none !important;
  letter-spacing: 0.05em;
}
div.stButton > button[kind="primary"]:hover {
  opacity: 0.9;
  transform: translateY(-1px);
}

/* ── Secondary / default buttons ── */
div.stButton > button {
  border: 1px solid var(--gold) !important;
  color: var(--navy) !important;
}

/* ── Download buttons ── */
div.stDownloadButton > button {
  background: var(--navy) !important;
  color: #FFFFFF !important;
  border: 1px solid var(--navy-mid) !important;
}
div.stDownloadButton > button:hover {
  background: var(--navy-mid) !important;
}

/* ── Metrics ── */
[data-testid="stMetric"] {
  background: var(--grey-light);
  border-top: 3px solid var(--gold);
  border-radius: 2px;
  padding: 1rem !important;
}
[data-testid="stMetricLabel"] { color: var(--text-mid) !important; font-size: 0.75rem !important; }
[data-testid="stMetricValue"] { color: var(--navy) !important; font-weight: 700 !important; }

/* ── Tab strip ── */
[data-testid="stTabs"] button[data-baseweb="tab"] {
  color: var(--text-mid) !important;
  font-weight: 500;
}
[data-testid="stTabs"] button[data-baseweb="tab"][aria-selected="true"] {
  color: var(--navy) !important;
  border-bottom: 2px solid var(--gold) !important;
}

/* ── Info / warning / error banners ── */
[data-testid="stAlert"][data-baseweb="notification"] {
  border-radius: 2px !important;
}

/* ── Page headings ── */
h1 { color: var(--navy) !important; }
h2, h3 { color: var(--navy) !important; }

/* ── Divider ── */
hr { border-color: var(--grey-mid) !important; }
</style>
""", unsafe_allow_html=True)

# ── Session state bootstrap ───────────────────────────────────────────────────

def _init_state():
    defaults = {
        # Shared
        "mode": "standard",
        # Standard mode
        "std_df_users":   None, "std_df_tcodes":  None, "std_df_matrix": None,
        "std_cols_users": {},   "std_cols_tcodes": {},   "std_cols_matrix": {},
        "std_results":    None,
        # GRC mode
        "grc_df_1251":    None, "grc_df_users":   None, "grc_df_matrix": None,
        "grc_cols_1251":  {},   "grc_cols_users":  {},   "grc_cols_matrix": {},
        "grc_results":    None,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init_state()


# ── File loading helpers ──────────────────────────────────────────────────────

def _load_uploaded(uploaded_file) -> pd.DataFrame:
    """Convert a Streamlit UploadedFile to a DataFrame."""
    name = uploaded_file.name.lower()
    if name.endswith((".xlsx", ".xls")):
        return pd.read_excel(uploaded_file, dtype=str, na_filter=False)

    # TXT / CSV — write to temp file so txt_loader can handle SAP pipe format
    # with proper encoding detection
    content = uploaded_file.read()
    suffix  = os.path.splitext(name)[1] or ".txt"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(content)
        tmp_path = tmp.name
    try:
        return load_txt_auto(tmp_path)
    finally:
        os.unlink(tmp_path)


def _describe(df: pd.DataFrame) -> str:
    return f"{len(df):,} rows × {len(df.columns)} columns"


# ── Demo-mode helpers ─────────────────────────────────────────────────────────

def _limit(df: Optional[pd.DataFrame], n: int = DEMO_MAX_ROWS) -> pd.DataFrame:
    if df is None or df.empty:
        return df
    return df.head(n) if DEMO_MODE else df


def _demo_banner():
    st.markdown(
        f'<div style="'
        f'background:rgba(184,144,42,0.08);'
        f'border:1px solid rgba(184,144,42,0.35);'
        f'border-left:4px solid #B8902A;'
        f'border-radius:2px;padding:12px 16px;'
        f'color:#3A4F6A;font-size:0.88rem;line-height:1.6;">'
        f'🔒 <strong style="color:#0B1F3A;">Modo Demo</strong> — '
        f'Los resultados están limitados a una vista previa. '
        f'Contactanos en <a href="mailto:{CONTACT_EMAIL}" style="color:#B8902A;">{CONTACT_EMAIL}</a> '
        f'para acceso completo.'
        f'</div>',
        unsafe_allow_html=True,
    )


def _upgrade_cta():
    st.markdown(
        f'<div style="'
        f'background:linear-gradient(135deg,rgba(11,31,58,0.04),rgba(184,144,42,0.06));'
        f'border:1px solid rgba(184,144,42,0.3);'
        f'border-radius:2px;padding:1.2rem 1.5rem;margin-top:1rem;'
        f'display:flex;align-items:center;gap:16px;">'
        f'<div style="'
        f'width:40px;height:40px;flex-shrink:0;'
        f'background:linear-gradient(135deg,#B8902A,#D4A843);'
        f'clip-path:polygon(50% 0%,100% 25%,100% 75%,50% 100%,0% 75%,0% 25%);">'
        f'</div>'
        f'<div>'
        f'<div style="font-weight:700;color:#0B1F3A;font-size:0.9rem;">¿Necesitás los resultados completos?</div>'
        f'<div style="color:#3A4F6A;font-size:0.82rem;margin-top:2px;">'
        f'Escribinos a <a href="mailto:{CONTACT_EMAIL}" style="color:#B8902A;">{CONTACT_EMAIL}</a> '
        f'o visitá <a href="{CONTACT_URL}" target="_blank" style="color:#1A4A8A;">{CONTACT_URL}</a>'
        f'</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )


# ── Reusable UI components ────────────────────────────────────────────────────

def _show_df(label: str, df: Optional[pd.DataFrame], icon: str = "📋"):
    """Show a labeled result table, applying demo limits."""
    st.markdown(f"### {icon} {label}")
    if df is None or df.empty:
        st.info("No results for this section.")
        return

    display = _limit(df)
    total   = len(df)
    shown   = len(display)

    if DEMO_MODE and shown < total:
        st.caption(
            f"Showing **{shown}** of **{total:,}** records — "
            f"[unlock full results]({CONTACT_URL})"
        )
    st.dataframe(display, use_container_width=True, hide_index=True)


def _detection_badge(label: str, col: Optional[str], conf: str):
    """Render a green/yellow/red badge for column detection."""
    if col:
        icon  = "✅" if conf == "high" else "⚠️"
        color = "green" if conf == "high" else "orange"
        st.markdown(
            f'<span style="color:{color}">{icon} **{label}**: `{col}`</span>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f'<span style="color:red">❌ **{label}**: not detected</span>',
            unsafe_allow_html=True,
        )


def _col_selector(label: str, detected: Optional[str], columns: list) -> str:
    """Show detected column or a selectbox fallback."""
    if detected and detected in columns:
        return detected
    idx = columns.index(detected) if detected and detected in columns else 0
    return st.selectbox(
        f"Select column for **{label}**",
        options=columns,
        index=idx,
        key=f"colsel_{label.replace(' ', '_')}",
    )


# ── Sidebar ───────────────────────────────────────────────────────────────────

def _sidebar():
    with st.sidebar:
        # Brand header — navy background set via CSS
        st.markdown(
            """
            <div style="padding:1.2rem 0 0.5rem; text-align:center;">
              <div style="
                display:inline-flex; align-items:center; gap:10px;
                font-family:'Barlow Condensed',sans-serif;
              ">
                <div style="
                  width:32px; height:32px;
                  background:linear-gradient(135deg,#B8902A,#D4A843);
                  clip-path:polygon(50% 0%,100% 25%,100% 75%,50% 100%,0% 75%,0% 25%);
                "></div>
                <span style="
                  font-size:1.1rem; font-weight:700;
                  letter-spacing:0.1em; text-transform:uppercase; color:#FFFFFF;
                ">INTEGRITY<span style="color:#D4A843;">ONE</span></span>
              </div>
              <div style="
                font-size:0.7rem; letter-spacing:0.18em; text-transform:uppercase;
                color:#6E85A0; margin-top:4px;
              ">SAP Risk Analyzer</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.divider()

        if DEMO_MODE:
            st.markdown(
                '<div style="background:rgba(184,144,42,0.15);border:1px solid rgba(212,168,67,0.4);'
                'border-radius:2px;padding:8px 12px;font-size:0.78rem;color:#D4A843;'
                'letter-spacing:0.05em;text-align:center;">🔒 DEMO MODE</div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<div style="background:rgba(46,111,196,0.15);border:1px solid rgba(46,111,196,0.4);'
                'border-radius:2px;padding:8px 12px;font-size:0.78rem;color:#7EB6FF;'
                'text-align:center;">✅ Full Mode</div>',
                unsafe_allow_html=True,
            )

        st.divider()

        mode = st.radio(
            "Analysis Type",
            options=["standard", "grc"],
            format_func=lambda x: "📊 Standard Analysis" if x == "standard" else "🔐 GRC Analysis",
            key="mode",
        )

        st.divider()
        st.caption("**Standard** — AGR_USERS · AGR_TCODES · Risk Matrix")
        st.caption("**GRC** — AGR_1251 · AGR_USERS · GRC Risk Matrix")

        if DEMO_MODE:
            st.divider()
            st.markdown(
                f'<div style="font-size:0.78rem;color:#C8D2E0;line-height:1.6;">'
                f'<strong style="color:#D4A843;">Acceso completo</strong><br>'
                f'<a href="mailto:{CONTACT_EMAIL}" style="color:#D4A843;">{CONTACT_EMAIL}</a><br>'
                f'<a href="{CONTACT_URL}" target="_blank" style="color:#7EB6FF;">{CONTACT_URL}</a>'
                f'</div>',
                unsafe_allow_html=True,
            )

        st.divider()
        st.markdown(
            f'<div style="font-size:0.68rem;color:#6E85A0;text-align:center;">'
            f'© 2025 Integrity One<br>Córdoba, Argentina</div>',
            unsafe_allow_html=True,
        )


# ══════════════════════════════════════════════════════════════════════════════
# STANDARD MODE
# ══════════════════════════════════════════════════════════════════════════════

def _std_upload_section():
    st.subheader("📂 Upload SAP Files")
    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown("**1. AGR_USERS** (`.txt`)")
        f = st.file_uploader("AGR_USERS", type=["txt", "csv", "xlsx"],
                             key="std_up_users", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.std_df_users = df
                det = cd.detect_agr_users_columns(df)
                st.session_state.std_cols_users = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k, (c, conf) in det.items():
                    _detection_badge(k.upper(), c, conf)
            except Exception as e:
                st.error(f"Error: {e}")

    with col2:
        st.markdown("**2. AGR_TCODES** (`.txt`)")
        f = st.file_uploader("AGR_TCODES", type=["txt", "csv", "xlsx"],
                             key="std_up_tcodes", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.std_df_tcodes = df
                det = cd.detect_agr_tcodes_columns(df)
                st.session_state.std_cols_tcodes = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k, (c, conf) in det.items():
                    _detection_badge(k.upper(), c, conf)
            except Exception as e:
                st.error(f"Error: {e}")

    with col3:
        st.markdown("**3. Risk Matrix** (`.xlsx`)")
        f = st.file_uploader("Risk Matrix", type=["xlsx", "xls", "csv", "txt"],
                             key="std_up_matrix", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.std_df_matrix = df
                det = cd.detect_matriz_riesgo_columns(df)
                st.session_state.std_cols_matrix = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k in ("tipo", "nivel", "transaccion_1"):
                    c, conf = det[k]
                    _detection_badge(k, c, conf)
            except Exception as e:
                st.error(f"Error: {e}")


def _std_resolve_columns() -> dict | None:
    """Show column selectors for any missing required column. Returns resolved dict or None."""
    s   = st.session_state
    dfu = s.std_df_users
    dft = s.std_df_tcodes
    dfm = s.std_df_matrix

    cols_u = s.std_cols_users.copy()
    cols_t = s.std_cols_tcodes.copy()
    cols_m = s.std_cols_matrix.copy()

    any_missing = (
        not cols_u.get("user") or not cols_u.get("role")
        or not cols_t.get("role") or not cols_t.get("tcode")
        or not cols_m.get("tipo") or not cols_m.get("nivel")
        or not cols_m.get("transaccion_1")
    )

    if any_missing:
        with st.expander("⚙️ Column Resolution (some columns not auto-detected)", expanded=True):
            c1, c2 = st.columns(2)
            with c1:
                if not cols_u.get("user"):
                    cols_u["user"] = st.selectbox("AGR_USERS — User column",
                                                   dfu.columns.tolist(), key="res_uu")
                if not cols_u.get("role"):
                    cols_u["role"] = st.selectbox("AGR_USERS — Role column",
                                                   dfu.columns.tolist(), key="res_ur")
                if not cols_t.get("role"):
                    cols_t["role"] = st.selectbox("AGR_TCODES — Role column",
                                                   dft.columns.tolist(), key="res_tr")
                if not cols_t.get("tcode"):
                    cols_t["tcode"] = st.selectbox("AGR_TCODES — TCODE column",
                                                    dft.columns.tolist(), key="res_tc")
            with c2:
                if not cols_m.get("tipo"):
                    cols_m["tipo"] = st.selectbox("Matrix — Risk Type column",
                                                   dfm.columns.tolist(), key="res_mt")
                if not cols_m.get("nivel"):
                    cols_m["nivel"] = st.selectbox("Matrix — Level column",
                                                    dfm.columns.tolist(), key="res_mn")
                if not cols_m.get("transaccion_1"):
                    cols_m["transaccion_1"] = st.selectbox("Matrix — Transaction 1 column",
                                                            dfm.columns.tolist(), key="res_mx")

    return {"users": cols_u, "tcodes": cols_t, "matrix": cols_m}


def _std_run_analysis(cols: dict):
    s = st.session_state
    dfu = s.std_df_users
    dft = s.std_df_tcodes
    dfm = s.std_df_matrix

    cu, ct, cm = cols["users"], cols["tcodes"], cols["matrix"]

    fn_cols = [cm.get(f"funcion_{i}") for i in range(1, 4) if cm.get(f"funcion_{i}")]
    tx_cols = [cm.get(f"transaccion_{i}") for i in range(1, 4) if cm.get(f"transaccion_{i}")]
    has_sod = len(fn_cols) >= 2 and len(tx_cols) >= 2

    progress = st.progress(0, text="Starting analysis…")

    def _cb(v):
        progress.progress(min(v, 99), text=f"Processing… {v}%")

    # TC roles
    _cb(5)
    df_roles_tc = analyzers.clasificar_roles_tc(
        df_tcodes=dft, role_col=ct["role"], tcode_col=ct["tcode"],
        df_matriz=dfm, mat_tipo_col=cm["tipo"], mat_nivel_col=cm["nivel"],
        mat_nombre_col=cm.get("nombre"), mat_id_col=cm.get("id"),
        mat_tx1_col=cm["transaccion_1"], progress_cb=_cb,
    )
    _cb(35)

    # SOD roles
    if has_sod:
        pairs   = list(zip(fn_cols, tx_cols))
        fn_cols = [p[0] for p in pairs]
        tx_cols = [p[1] for p in pairs]
        df_roles_sod = analyzers.clasificar_roles_sod(
            df_tcodes=dft, role_col=ct["role"], tcode_col=ct["tcode"],
            df_matriz=dfm, mat_tipo_col=cm["tipo"], mat_nivel_col=cm["nivel"],
            mat_nombre_col=cm.get("nombre"), mat_id_col=cm.get("id"),
            mat_fn_cols=fn_cols, mat_tx_cols=tx_cols, progress_cb=_cb,
        )
    else:
        df_roles_sod = pd.DataFrame(columns=[ct["role"], "SOD", "Conflictos SOD", "Nivel SOD"])
        st.warning("SOD analysis skipped — Función 2 / Transacción 2 not detected in matrix.")
    _cb(65)

    # TC users
    df_usuarios_tc = analyzers.identificar_usuarios_tc(
        df_usuarios_roles=dfu, usuarios_col=cu["user"], ur_roles_col=cu["role"],
        df_roles_tc=df_roles_tc, rc_roles_col=ct["role"],
    )
    _cb(80)

    # SOD users (cross-role)
    df_usuarios_sod = analyzers.identificar_usuarios_sod_completo(
        df_usuarios_roles=dfu, usuarios_col=cu["user"], ur_roles_col=cu["role"],
        df_tcodes=dft, tc_roles_col=ct["role"], tcode_col=ct["tcode"],
        df_matriz=dfm, mat_tipo_col=cm["tipo"], mat_nivel_col=cm["nivel"],
        mat_nombre_col=cm.get("nombre"), mat_id_col=cm.get("id"),
        mat_fn_cols=fn_cols if has_sod else [],
        mat_tx_cols=tx_cols if has_sod else [],
        progress_cb=_cb,
    )
    _cb(99)
    progress.progress(100, text="Done!")

    st.session_state.std_results = {
        "roles_tc":     df_roles_tc,
        "roles_sod":    df_roles_sod,
        "usuarios_tc":  df_usuarios_tc,
        "usuarios_sod": df_usuarios_sod,
        "user_col":     cu["user"],
    }


def _std_show_results():
    r = st.session_state.std_results
    if not r:
        return

    if DEMO_MODE:
        _demo_banner()

    # ── Summary metrics ───────────────────────────────────────────────────────
    df_rtc  = r["roles_tc"]
    df_rsod = r["roles_sod"]
    df_utc  = r["usuarios_tc"]
    df_usod = r["usuarios_sod"]
    user_col = r["user_col"]

    n_tc   = int((df_rtc["Criticidad"] == "Crítico").sum()) if df_rtc is not None else 0
    n_sod  = int((df_rsod["SOD"] == "Conflicto SOD").sum()) if df_rsod is not None and "SOD" in df_rsod.columns else 0
    n_utc  = int(df_utc[user_col].nunique()) if df_utc is not None and not df_utc.empty else 0
    n_usod = int(df_usod[user_col].nunique()) if df_usod is not None and not df_usod.empty else 0

    st.markdown("### 📊 Summary")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Critical Roles (TC)",    n_tc)
    m2.metric("Roles with SOD",         n_sod)
    m3.metric("Users with TC Roles",    n_utc)
    m4.metric("Users with SOD",         n_usod)

    st.divider()

    # ── Results tabs ──────────────────────────────────────────────────────────
    t1, t2, t3, t4, t5 = st.tabs([
        "🚨 Critical Roles (TC)",
        "⚠️ Roles with SOD",
        "👤 Users — TC",
        "👥 Users — SOD",
        "📥 Download",
    ])

    with t1:
        _show_df("Critical Roles (TC)", df_rtc, "🚨")
    with t2:
        _show_df("Roles with SOD Conflicts", df_rsod, "⚠️")
    with t3:
        _show_df("Users with Critical Roles", df_utc, "👤")
    with t4:
        _show_df("Users with SOD Conflicts", df_usod, "👥")
    with t5:
        _download_section_std(r)

    if DEMO_MODE:
        _upgrade_cta()


def _download_section_std(r: dict):
    st.markdown("### 📥 Download Reports")
    if DEMO_MODE:
        st.info("🔒 Downloads are disabled in demo mode.")
        _upgrade_cta()
        return

    for key, label, default_name in [
        ("roles_tc",    "Critical Roles (TC)",    "roles_tc.xlsx"),
        ("roles_sod",   "Roles with SOD",         "roles_sod.xlsx"),
        ("usuarios_tc", "Users — TC Roles",       "users_tc.xlsx"),
        ("usuarios_sod","Users — SOD Conflicts",  "users_sod.xlsx"),
    ]:
        df = r.get(key)
        if df is not None and not df.empty:
            buf = io.BytesIO()
            df.to_excel(buf, index=False, sheet_name=label[:31])
            st.download_button(
                label=f"⬇️ {label}",
                data=buf.getvalue(),
                file_name=default_name,
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                key=f"dl_{key}",
            )


def render_standard_mode():
    st.markdown(
        '<p style="font-size:0.72rem;font-weight:600;letter-spacing:0.22em;'
        'text-transform:uppercase;color:#B8902A;margin-bottom:4px;">'
        '— Análisis Estándar</p>',
        unsafe_allow_html=True,
    )
    st.title("Roles Críticos & Conflictos SOD")
    st.caption("AGR_USERS · AGR_TCODES · Matriz de Riesgo TC/SOD")
    st.divider()

    _std_upload_section()

    s = st.session_state
    all_loaded = all(df is not None for df in (
        s.std_df_users, s.std_df_tcodes, s.std_df_matrix
    ))

    if not all_loaded:
        st.info("Upload all three files to enable analysis.")
        return

    st.divider()
    cols = _std_resolve_columns()

    st.divider()
    if st.button("▶️ Run Standard Analysis", type="primary", use_container_width=True):
        with st.spinner("Running analysis…"):
            try:
                _std_run_analysis(cols)
                st.success("Analysis complete!")
            except Exception as e:
                st.error(f"Analysis failed: {e}")

    if s.std_results:
        st.divider()
        _std_show_results()


# ══════════════════════════════════════════════════════════════════════════════
# GRC MODE
# ══════════════════════════════════════════════════════════════════════════════

def _grc_upload_section():
    st.subheader("📂 Upload SAP Files")
    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown("**1. AGR_1251** (`.txt`)")
        f = st.file_uploader("AGR_1251", type=["txt", "csv", "xlsx"],
                             key="grc_up_1251", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.grc_df_1251 = df
                det = re_.detect_agr1251_cols(df)
                st.session_state.grc_cols_1251 = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k in ("role", "object", "field", "low"):
                    c, conf = det[k]
                    _detection_badge(k.upper(), c, conf)
            except Exception as e:
                st.error(f"Error: {e}")

    with col2:
        st.markdown("**2. AGR_USERS** (`.txt`)")
        f = st.file_uploader("AGR_USERS (GRC)", type=["txt", "csv", "xlsx"],
                             key="grc_up_users", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.grc_df_users = df
                det = re_.detect_agrusers_cols_grc(df)
                st.session_state.grc_cols_users = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k, (c, conf) in det.items():
                    _detection_badge(k.upper(), c, conf)
            except Exception as e:
                st.error(f"Error: {e}")

    with col3:
        st.markdown("**3. GRC Risk Matrix** (`.xlsx`)")
        f = st.file_uploader("GRC Matrix", type=["xlsx", "xls", "csv", "txt"],
                             key="grc_up_matrix", label_visibility="collapsed")
        if f:
            try:
                df = _load_uploaded(f)
                st.session_state.grc_df_matrix = df
                det = re_.detect_matrix_cols(df)
                st.session_state.grc_cols_matrix = {k: v[0] for k, v in det.items()}
                st.success(f"Loaded — {_describe(df)}")
                for k in ("risk_id", "function", "object", "field", "from"):
                    c, conf = det[k]
                    _detection_badge(k, c, conf)
            except Exception as e:
                st.error(f"Error: {e}")


def _grc_resolve_columns() -> dict | None:
    s  = st.session_state
    c1 = s.grc_cols_1251.copy()
    cu = s.grc_cols_users.copy()
    cm = s.grc_cols_matrix.copy()

    any_missing = (
        not all(c1.get(k) for k in ("role", "object", "field", "low"))
        or not all(cu.get(k) for k in ("user", "role"))
        or not all(cm.get(k) for k in ("risk_id", "function", "object", "field", "from"))
    )

    if any_missing:
        with st.expander("⚙️ Column Resolution", expanded=True):
            c_a, c_b = st.columns(2)
            df1251 = s.grc_df_1251
            dfusers = s.grc_df_users
            dfmat = s.grc_df_matrix
            with c_a:
                for k, lbl in [("role","AGR_1251 Role"),("object","Object"),
                                ("field","Field"),("low","LOW Value")]:
                    if not c1.get(k):
                        c1[k] = st.selectbox(lbl, df1251.columns.tolist(), key=f"gres_1_{k}")
                if not c1.get("high"):
                    c1["high"] = st.selectbox("HIGH Value (optional)",
                                              df1251.columns.tolist(), key="gres_1_high")
            with c_b:
                for k, lbl in [("user","AGR_USERS User"),("role","AGR_USERS Role")]:
                    if not cu.get(k):
                        cu[k] = st.selectbox(lbl, dfusers.columns.tolist(), key=f"gres_u_{k}")
                for k, lbl in [("risk_id","Risk ID"),("function","Function"),
                                ("object","Auth Object"),("field","Field"),("from","Value From")]:
                    if not cm.get(k):
                        cm[k] = st.selectbox(lbl, dfmat.columns.tolist(), key=f"gres_m_{k}")

    return {"agr1251": c1, "users": cu, "matrix": cm}


def _grc_run_analysis(cols: dict):
    s = st.session_state
    df1251  = s.grc_df_1251
    dfusers = s.grc_df_users
    dfmat   = s.grc_df_matrix

    c1 = cols["agr1251"]
    cu = cols["users"]
    cm = cols["matrix"]

    agr1251_cols = {
        "role":   c1["role"],
        "object": c1["object"],
        "field":  c1["field"],
        "low":    c1["low"],
        "high":   c1.get("high") or c1["low"],
    }
    agr_users_cols = {"user": cu["user"], "role": cu["role"]}
    matrix_cols = {k: v for k, v in cm.items() if v}
    if not matrix_cols.get("to"):
        matrix_cols["to"] = matrix_cols.get("from")

    progress = st.progress(0, text="Starting GRC analysis…")

    def _cb(v):
        progress.progress(min(v, 99), text=f"Processing… {v}%")

    df_roles_sod, df_users_sod = re_.run_grc_analysis(
        df_agr1251    = df1251,
        df_agr_users  = dfusers,
        df_matrix     = dfmat,
        agr1251_cols  = agr1251_cols,
        agr_users_cols= agr_users_cols,
        matrix_cols   = matrix_cols,
        progress_cb   = _cb,
    )
    progress.progress(100, text="Done!")

    st.session_state.grc_results = {
        "roles_sod": df_roles_sod,
        "users_sod": df_users_sod,
    }


def _grc_show_results():
    r = st.session_state.grc_results
    if not r:
        return

    if DEMO_MODE:
        _demo_banner()

    df_rsod = r["roles_sod"]
    df_usod = r["users_sod"]

    st.markdown("### 📊 Summary")
    m1, m2 = st.columns(2)
    m1.metric("Roles with SOD Conflict",  len(df_rsod) if df_rsod is not None else 0)
    m2.metric("Users with SOD Conflict",  len(df_usod) if df_usod is not None else 0)

    st.divider()

    t1, t2, t3 = st.tabs(["⚠️ Roles with SOD", "👥 Users with SOD", "📥 Download"])

    with t1:
        _show_df("Roles with SOD Conflicts (GRC)", df_rsod, "⚠️")
    with t2:
        _show_df("Users with SOD Conflicts (GRC)", df_usod, "👥")
    with t3:
        _download_section_grc(r)

    if DEMO_MODE:
        _upgrade_cta()


def _download_section_grc(r: dict):
    st.markdown("### 📥 Download GRC Report")
    if DEMO_MODE:
        st.info("🔒 Downloads are disabled in demo mode.")
        _upgrade_cta()
        return

    df_roles = r.get("roles_sod")
    df_users = r.get("users_sod")
    if df_roles is not None and df_users is not None:
        buf = io.BytesIO()
        export_grc_excel(df_roles, df_users, buf)
        st.download_button(
            label="⬇️ Download GRC Report (Excel — 2 sheets)",
            data=buf.getvalue(),
            file_name="grc_sod_report.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            key="dl_grc",
        )


def render_grc_mode():
    st.markdown(
        '<p style="font-size:0.72rem;font-weight:600;letter-spacing:0.22em;'
        'text-transform:uppercase;color:#B8902A;margin-bottom:4px;">'
        '— Análisis Personalizado GRC</p>',
        unsafe_allow_html=True,
    )
    st.title("Análisis por Objetos de Autorización")
    st.caption("AGR_1251 · AGR_USERS · Matriz de Riesgo GRC")
    st.divider()

    _grc_upload_section()

    s = st.session_state
    all_loaded = all(df is not None for df in (
        s.grc_df_1251, s.grc_df_users, s.grc_df_matrix
    ))

    if not all_loaded:
        st.info("Upload all three files to enable analysis.")
        return

    st.divider()
    cols = _grc_resolve_columns()

    st.divider()
    if st.button("▶️ Run GRC Analysis", type="primary", use_container_width=True):
        with st.spinner("Running GRC analysis…"):
            try:
                _grc_run_analysis(cols)
                st.success("GRC analysis complete!")
            except Exception as e:
                st.error(f"Analysis failed: {e}")

    if s.grc_results:
        st.divider()
        _grc_show_results()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    _sidebar()

    mode = st.session_state.get("mode", "standard")
    if mode == "standard":
        render_standard_mode()
    else:
        render_grc_mode()


if __name__ == "__main__":
    main()
