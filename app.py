"""
dashboard/app.py — Nexora Logistics korporativ portali va SOC monitoring paneli (Streamlit + Plotly), UZ/EN.

Bitta ilovada ikki bo'lim:
  1) Korporativ portal — tashrif buyuruvchi (yoki hujumchi) ishlaydigan veb-sensor. Barcha so'rovlar
     core/web_honeypot.py dagi aynan o'sha WebPortal mantiqidan o'tadi va bazaga yoziladi.
  2) SOC monitoring markazi — jonli kill-chain, hodisalar oqimi va ilmiy baholash (benchmark).

Ishga tushirish:  python main.py dashboard    (yoki: streamlit run dashboard/app.py)
"""
import html
import json
import os
import sys
import urllib.parse
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
from analytics import evaluator  # noqa: E402
from analytics.mitre_mapper import TECHNIQUES  # noqa: E402
from core.database import get_db  # noqa: E402
from core.engine import HoneypotEngine  # noqa: E402
from core.web_honeypot import IT_NOTES_FILE, VIP_FILE, WebPortal, sql_error_text, vip_clients_rows  # noqa: E402
from simulator import attack_generator as sim  # noqa: E402

st.set_page_config(page_title="Nexora Logistics · SOC Platform", page_icon="🛡️", layout="wide")

DISPLAY_TZ = "Asia/Tashkent"
MODE_COLORS = {config.MODE_TRADITIONAL: "#f2a93b", config.MODE_HYBRID: "#4f8cff"}
SEV_COLORS = {"info": "#5b6578", "low": "#3fa7d6", "medium": "#f2c14e", "high": "#f28c38",
              "critical": "#e5484d"}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
TEMPLATE = "plotly_dark"
RECON_TYPES = {"sqli", "xss", "lfi", "rce", "scanner", "brute_force"}
DISCOVERY_TYPES = {"discovery", "privesc", "credential_dump"}
INTERNAL_PATHS = ("/portal", "/backup", "/clients", "/it-notes")

st.markdown("""
<style>
.block-container{padding-top:1.2rem}
.kpi{background:#141a26;border:1px solid #232c3d;border-radius:12px;padding:14px 16px}
.kpi .v{font-size:1.9rem;font-weight:700;line-height:1.1}
.kpi .l{color:#8a96b0;font-size:.82rem;text-transform:uppercase;letter-spacing:.04em}
.kpi .s{color:#8a96b0;font-size:.8rem;margin-top:4px}
.nx-head{background:linear-gradient(90deg,#0d3b66,#145a8d);border-radius:12px;padding:18px 24px;margin-bottom:14px}
.nx-head .b{font-size:1.65rem;font-weight:700;color:#fff}
.nx-head .t{color:#cfe3ff;font-size:.98rem;margin-top:2px}
.nx-head .n{color:#9fc4ee;font-size:.85rem;margin-top:10px;letter-spacing:.02em}
.nx-hero{background:#141a26;border:1px solid #232c3d;border-radius:12px;padding:18px 22px;margin-bottom:12px}
.nx-hero h3{margin:0 0 6px 0}
.nx-ops{background:#0f2b1f;border:1px solid #1f5c40;border-radius:12px;padding:14px 20px;margin-bottom:10px}
.kc{display:flex;gap:10px;align-items:stretch;margin:6px 0 14px 0}
.kc .st{flex:1;border-radius:12px;padding:14px 14px;border:1px solid}
.kc .ok{background:#0f2b1f;border-color:#1f7a4d}
.kc .hit{background:#3a1114;border-color:#e5484d;box-shadow:0 0 18px rgba(229,72,77,.45)}
.kc .num{font-size:.78rem;color:#8a96b0;text-transform:uppercase;letter-spacing:.05em}
.kc .name{font-weight:700;font-size:1.0rem;margin:4px 0 8px 0}
.kc .meta{font-size:.85rem;color:#c9d2e3}
.kc .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.kc .ok .dot{background:#2fbf71}.kc .hit .dot{background:#e5484d}
.kc .arrow{align-self:center;color:#5b6578;font-size:1.4rem}
</style>""", unsafe_allow_html=True)

# ==========================================================================
#  Sidebar: til va ma'lumot manbai
# ==========================================================================
with st.sidebar:
    lang_label = st.radio("🌐 Til / Language", ["O'zbekcha", "English"], horizontal=True)
    lang = "uz" if lang_label == "O'zbekcha" else "en"


def T(key):
    return config.t(key, lang)


MODE_LABEL = {config.MODE_TRADITIONAL: T("mode_traditional"), config.MODE_HYBRID: T("mode_ai_hybrid")}


# ==========================================================================
#  Benchmark (300 ssenariy, seed 42) — bazada bo'lmasa bir marta yaratiladi
#  (Streamlit Cloud'da ilova bo'sh bazadan ishga tushsa ham natijalar 58,5 -> 80,9 bo'lib qoladi)
# ==========================================================================
@st.cache_resource(show_spinner=False)
def ensure_benchmark():
    if not evaluator.list_batches("benchmark"):
        sim.run_benchmark(runs=300, seed=42, replace=True)
    return True


ensure_benchmark()


# ==========================================================================
#  Korporativ portal sensori (AI-Hybrid dvigateli, jonli manba)
# ==========================================================================
@st.cache_resource(show_spinner=False)
def portal_service():
    engine = HoneypotEngine(config.MODE_HYBRID, source="live", db=get_db())
    return engine, WebPortal(engine)


def _client_identity():
    headers = {}
    try:
        headers = {str(k).lower(): v for k, v in st.context.headers.items() if isinstance(v, str)}
    except Exception:
        pass
    ip = headers.get("x-forwarded-for", "").split(",")[0].strip()
    if not ip:
        try:
            ip = st.context.ip_address
        except Exception:
            ip = None
    ip = ip if isinstance(ip, str) and ip else "127.0.0.1"
    ua = headers.get("user-agent")
    return ip[:64], (ua if isinstance(ua, str) and ua else "Mozilla/5.0")


def _portal_session():
    if "hp_session" not in st.session_state:
        engine, _ = portal_service()
        ip, ua = _client_identity()
        st.session_state["hp_session"] = engine.open_session("web", ip, ua[:200])
        st.session_state["hp_ua"] = ua
    return st.session_state["hp_session"]


def portal_call(method, path, query=None, form=None):
    """Portal harakatini WebPortal orqali o'tkazadi: klassifikatsiya, MITRE va canary — bazaga."""
    _, portal = portal_service()
    s = _portal_session()
    headers = {"user-agent": st.session_state.get("hp_ua", "Mozilla/5.0")}
    status, _ctype, body, extra = portal.handle(s, method, path, dict(query or {}), dict(form or {}), "",
                                                headers)
    return status, body, extra


def _safe_inline(text):
    """Foydalanuvchi kiritgan matnni markdown ichida xavfsiz ko'rsatish."""
    return "`" + str(text).replace("`", "'")[:80] + "`"


# ==========================================================================
#  Sidebar: sensorlar va boshqaruv
# ==========================================================================
with st.sidebar:
    source_opts = {"benchmark": T("source_benchmark"), "live": T("source_live"), "all": T("source_all")}
    source = st.selectbox(T("data_source"), list(source_opts), format_func=source_opts.get)

    st.markdown(f"**{T('server_status')}**")
    st.markdown(f"🟢 {T('sensor_portal')} — {T('online')}")
    status = sim.servers_status()
    with st.expander(f"{T('ext_sensors')} ({sum(status.values())}/{len(status)})"):
        for key, up in status.items():
            mode, proto = key.split(":")
            st.markdown(f"{'🟢' if up else '⚫'} {MODE_LABEL[mode]} · {proto.upper()} "
                        f"`:{config.ports_for(mode)[proto]}` — {T('online') if up else T('offline')}")
        live_runs = st.number_input(T("live_runs"), 2, 100, 8)
        if st.button(T("run_live_sim"), width="stretch"):
            if not all(status.values()):
                st.error(T("servers_down"))
            else:
                bar = st.progress(0.0, text=T("sim_running"))
                sim.run_live(runs=int(live_runs), progress=lambda p: bar.progress(p, text=T("sim_running")))
                st.cache_data.clear()
                st.success(T("sim_done"))
    st.caption(f"{T('llm_status')}: " + (T("llm_on") if config.OPENAI_API_KEY else T("llm_off")))

    st.divider()
    st.markdown(f"**{T('controls')}**")
    bench_runs = st.number_input(T("benchmark_runs"), 20, 2000, 300, step=20)
    if st.button(T("seed_benchmark"), width="stretch"):
        bar = st.progress(0.0)
        # replace=True: tugma qayta bosilsa ham natija ikki marta sanalmaydi (n va p o'zgarmaydi)
        sim.run_benchmark(runs=int(bench_runs), seed=42, progress=bar.progress, replace=True)
        st.cache_data.clear()
        st.success(T("bench_done"))
    with st.expander(T("reset_live")):
        if st.button(T("reset_live"), width="stretch"):
            get_db().delete_source("live")
            st.session_state.pop("hp_session", None)
            st.session_state.pop("portal_auth", None)
            st.cache_data.clear()
            st.success(T("reset_live_done"))
    with st.expander(T("reset_db")):
        if st.checkbox(T("confirm_reset")) and st.button(T("reset_db"), width="stretch"):
            get_db().reset()
            st.cache_data.clear()
            st.cache_resource.clear()
            st.success(T("reset_done"))
    if st.button("🔄 " + T("refresh"), width="stretch"):
        st.cache_data.clear()


# ==========================================================================
#  Ma'lumot yuklash (keshlangan)
# ==========================================================================
def _where(src):
    return ("", ()) if src == "all" else (" WHERE source=?", (src,))


def _local_time(series):
    return pd.to_datetime(series, unit="s", utc=True).dt.tz_convert(DISPLAY_TZ).dt.tz_localize(None)


@st.cache_data(ttl=5)
def load_logs(src):
    w, p = _where(src)
    df = pd.DataFrame(get_db().fetch(f"SELECT * FROM attack_logs{w} ORDER BY ts", p))
    if not df.empty:
        df["time"] = _local_time(df["ts"])
    return df


@st.cache_data(ttl=5)
def load_sessions(src):
    w, p = _where(src)
    return pd.DataFrame(get_db().fetch(f"SELECT * FROM sessions{w}", p))


@st.cache_data(ttl=5)
def load_creds(src):
    w, p = _where(src)
    return pd.DataFrame(get_db().fetch(f"SELECT * FROM credentials_captured{w} ORDER BY ts DESC", p))


@st.cache_data(ttl=5)
def load_eval(src):
    # Benchmark: faqat eng so'nggi batch (eski bazada bir nechta benchmark qolgan bo'lsa ham
    # panel dissertatsiyadagi bitta tajribani ko'rsatadi). Jonli: barcha batchlar birga.
    batch = evaluator.latest_batch("benchmark") if src == "benchmark" else None
    return evaluator.evaluate(src, batch_id=batch)


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(df):
    """CSV/Excel formula in'ektsiyasidan himoya (CWE-1236).

    Hujumchi parol yoki buyruq sifatida '=HYPERLINK(...)' yuborishi mumkin; tahlilchi CSV ni
    Excel'da ochganda u formula sifatida bajarilmasligi uchun matn boshiga ' qo'shiladi.
    """
    out = df.copy()
    for col in out.columns:
        if out[col].dtype == object or pd.api.types.is_string_dtype(out[col]):
            out[col] = out[col].map(lambda v: "'" + v if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES)
                                    else v)
    return out


def kpi_card(col, label, value, sub=""):
    col.markdown(f"<div class='kpi'><div class='l'>{label}</div><div class='v'>{value}</div>"
                 f"<div class='s'>{sub}</div></div>", unsafe_allow_html=True)


main_tabs = st.tabs([T("tab_portal"), T("tab_soc")])

# ==========================================================================
#  1-BO'LIM. Nexora Logistics — korporativ portal
# ==========================================================================
with main_tabs[0]:
    st.markdown(f"<div class='nx-head'><div class='b'>🚚 {T('portal_brand')}</div>"
                f"<div class='t'>{T('portal_tagline')}</div><div class='n'>{T('portal_nav')}</div></div>",
                unsafe_allow_html=True)

    if not st.session_state.get("portal_auth"):
        st.markdown(f"<div class='nx-hero'><h3>{T('portal_hero')}</h3>{T('portal_hero_text')}</div>",
                    unsafe_allow_html=True)
        m1, m2, m3 = st.columns(3)
        m1.metric(T("portal_stat1"), "1 284")
        m2.metric(T("portal_stat2"), "6")
        m3.metric(T("portal_stat3"), "312")

        left, right = st.columns(2, gap="large")
        with left:
            st.subheader(T("track_title"))
            with st.form("track_form", clear_on_submit=False):
                tid = st.text_input(T("track_label"), placeholder=T("track_placeholder"))
                tracked = st.form_submit_button(T("track_button"), type="primary")
            if tracked:
                if not tid.strip():
                    st.session_state["track_result"] = ("empty", "")
                else:
                    code, _body, _ = portal_call("GET", "/track", {"id": tid})
                    st.session_state["track_result"] = ("error" if code == 500 else "ok", tid)
            kind, value = st.session_state.get("track_result", (None, ""))
            if kind == "empty":
                st.info(T("track_empty"))
            elif kind == "error":
                st.error(T("db_error"))
                st.code(sql_error_text(value), language="text", wrap_lines=True)
            elif kind == "ok":
                st.success(T("track_found").replace("**{tid}**", _safe_inline(value)))
                st.caption(T("track_route"))

        with right:
            st.subheader(T("login_title"))
            with st.form("login_form", clear_on_submit=False):
                user = st.text_input(T("login_user"))
                pwd = st.text_input(T("login_pass"), type="password")
                signed = st.form_submit_button(T("login_button"), type="primary")
            st.caption(T("login_note"))
            if signed:
                code, _body, extra = portal_call("POST", "/login", form={"username": user, "password": pwd})
                if code == 302 and extra.get("Location") == "/portal":
                    st.session_state["portal_auth"] = True
                    st.session_state["portal_user"] = user.split("'")[0].strip() or "admin"
                    st.session_state["ops_section"] = None
                    portal_call("GET", "/portal")
                    st.rerun()
                else:
                    st.error(T("login_failed"))
    else:
        top_l, top_r = st.columns([5, 1])
        top_l.markdown(f"<div class='nx-ops'><b>⚙️ {T('ops_title')}</b><br>"
                       f"{html.escape(T('ops_welcome').replace('**{user}**', st.session_state['portal_user'][:40]))}"
                       f"</div>", unsafe_allow_html=True)
        if top_r.button(T("logout"), width="stretch"):
            for k in ("portal_auth", "portal_user", "ops_section", "notes_open"):
                st.session_state.pop(k, None)
            st.rerun()

        sections = {"/backup": T("ops_sec_backup"), "/clients": T("ops_sec_clients"),
                    "/it-notes": T("ops_sec_notes")}
        chosen = st.segmented_control(T("ops_title"), list(sections), format_func=sections.get, default="/backup",
                                      label_visibility="collapsed", key="ops_choice")
        chosen = chosen or "/backup"
        if st.session_state.get("ops_section") != chosen:
            st.session_state["ops_section"] = chosen
            if chosen != "/it-notes":                     # IT eslatmasi faqat "ochish" bosilganda o'qiladi
                portal_call("GET", chosen)

        _, portal = portal_service()
        if chosen == "/backup":
            st.caption(T("backup_intro"))
            files = portal.fs.children("/srv/backup")
            hdr = st.columns([4, 2, 2, 2])
            for h, name in zip(hdr, [T("col_file"), T("col_size"), T("col_created"), ""]):
                h.markdown(f"**{name}**")
            for name in files:
                content = (config.CANARY_FILES[name]["content"] if name in config.CANARY_FILES
                           else portal.fs.nodes[f"/srv/backup/{name}"]["c"])
                c1, c2, c3, c4 = st.columns([4, 2, 2, 2])
                c1.markdown(f"📄 `{name}`")
                c2.write(f"{len(content) * 911:,} B")
                c3.write("2026-11-20 02:30")
                c4.download_button(T("download"), content.encode("utf-8", "replace"), file_name=name,
                                   key=f"dl_{name}", width="stretch", on_click=portal_call,
                                   args=("GET", "/backup/download", {"file": name}))
        elif chosen == "/clients":
            st.caption(T("clients_intro"))
            df = pd.DataFrame(vip_clients_rows())
            df["contract_value_usd"] = df["contract_value_usd"].astype(int).map(lambda v: f"${v:,}")
            st.dataframe(df[["client_id", "company", "contact", "contract_no", "contract_value_usd",
                             "payment_card", "swift", "valid_until"]], width="stretch", hide_index=True)
            st.download_button(T("export_csv"), config.CANARY_FILES[VIP_FILE]["content"].encode("utf-8"),
                               file_name=VIP_FILE, mime="text/csv", type="primary", key="dl_vip",
                               on_click=portal_call, args=("GET", "/clients/export"))
        else:
            st.caption(T("notes_intro"))
            st.markdown(f"📝 **{IT_NOTES_FILE}** — {T('notes_item')}")
            n1, n2, _ = st.columns([1, 1, 3])
            if n1.button(T("notes_open"), key="open_notes", width="stretch"):
                portal_call("GET", "/it-notes")
                st.session_state["notes_open"] = True
            n2.download_button(T("notes_download"), config.CANARY_FILES[IT_NOTES_FILE]["content"].encode("utf-8"),
                               file_name=IT_NOTES_FILE, mime="text/plain", key="dl_notes", width="stretch",
                               on_click=portal_call, args=("GET", "/it-notes", {"download": "1"}))
            if st.session_state.get("notes_open"):
                st.code(config.CANARY_FILES[IT_NOTES_FILE]["content"], language="text", wrap_lines=True)

# ==========================================================================
#  2-BO'LIM. SOC monitoring va tahlil markazi
# ==========================================================================
def _stage_hits(rows):
    """Bitta sessiya hodisalaridan kill-chain bosqichlarini aniqlaydi: {bosqich: birinchi hodisa}."""
    hits = {}
    for r in rows:                                   # rows vaqt bo'yicha o'sib boradi
        atype, mid, ev = r["attack_type"] or "", r["mitre_id"] or "", r["event_type"]
        payload = r["payload"] or ""
        if 1 not in hits and (atype in RECON_TYPES or mid.startswith("T1595")):
            hits[1] = r
        if 2 not in hits and (mid == "T1078" or (ev == "auth" and payload.endswith("-> OK"))):
            hits[2] = r
        if 3 not in hits and (atype in DISCOVERY_TYPES or
                              (ev == "http" and any(payload.startswith(f"GET {p}") for p in INTERNAL_PATHS))):
            hits[3] = r
        if 4 not in hits and r["is_canary_triggered"]:
            hits[4] = r
    return hits


def _canary_name(payload):
    if "clients/export" in payload:
        return VIP_FILE
    if "it-notes" in payload:
        return IT_NOTES_FILE
    return next((n for n in config.CANARY_FILES if n in payload), "canary")


def _readable_payload(payload):
    text = (payload or "").split(" | UA:")[0]
    try:
        text = urllib.parse.unquote_plus(text)
    except Exception:
        pass
    return text[:220]


def _fmt_time(ts):
    return pd.Timestamp(ts, unit="s", tz="UTC").tz_convert(DISPLAY_TZ).strftime("%H:%M:%S")


def _sev_style(value):
    color = SEV_COLORS.get(value)
    return f"background-color:{color};color:#0b0f17;font-weight:700" if color else ""


with main_tabs[1]:
    st.title("🛡️ " + T("app_title"))
    st.caption(T("app_subtitle"))

    @st.fragment(run_every=3)
    def live_soc():
        db = get_db()
        last = db.fetch("SELECT session_id FROM attack_logs WHERE source='live' AND severity!='info' "
                        "ORDER BY id DESC LIMIT 1")
        st.markdown(f"#### 🔴 {T('killchain_title')}")
        rows, sid = [], None
        if last:
            sid = last[0]["session_id"]
            rows = db.fetch("SELECT * FROM attack_logs WHERE session_id=? ORDER BY id", (sid,))
        hits = _stage_hits(rows)
        names = [T("kc_stage1"), T("kc_stage2"), T("kc_stage3"), T("kc_stage4")]
        parts = []
        for i, name in enumerate(names, start=1):
            r = hits.get(i)
            if r:
                if r["mitre_id"]:
                    detail = (f"{html.escape(r['mitre_id'])} &nbsp;·&nbsp; "
                              f"{html.escape((r['severity'] or '').upper())}")
                else:                                     # ichki sahifaga kirish: yo'lni ko'rsatamiz
                    detail = html.escape(_readable_payload(r["payload"]).split(" ")[-1][:40])
                meta = f"⏱ {_fmt_time(r['ts'])} &nbsp;·&nbsp; {detail}"
                parts.append(f"<div class='st hit'><div class='num'><span class='dot'></span>{i}</div>"
                             f"<div class='name'>{html.escape(name)}</div><div class='meta'>{meta}</div></div>")
            else:
                parts.append(f"<div class='st ok'><div class='num'><span class='dot'></span>{i}</div>"
                             f"<div class='name'>{html.escape(name)}</div>"
                             f"<div class='meta'>{html.escape(T('kc_waiting'))}…</div></div>")
            if i < 4:
                parts.append("<div class='arrow'>➔</div>")
        st.markdown(f"<div class='kc'>{''.join(parts)}</div>", unsafe_allow_html=True)

        if not rows:
            st.info(T("kc_none"))
            return
        if 4 in hits:
            r = hits[4]
            st.error("🚨 " + T("kc_alert").format(name=_canary_name(r["payload"] or ""),
                                                  mitre=r["mitre_id"] or ""))
        first = rows[0]
        st.caption(f"{T('kc_session')}: {first['src_ip']} · {first['protocol'].upper()} · "
                   f"{_fmt_time(first['ts'])}–{_fmt_time(rows[-1]['ts'])} · {len(rows)} {T('kc_events')}")

        st.markdown(f"**{T('live_feed')}**")
        feed = pd.DataFrame([{
            T("col_time"): _fmt_time(r["ts"]),
            T("col_ip"): r["src_ip"],
            T("col_proto"): (r["protocol"] or "").upper(),
            T("col_event"): r["event_type"],
            T("col_payload"): _readable_payload(r["payload"]),
            T("col_mitre"): r["mitre_id"] or "—",
            T("col_technique"): r["mitre_name"] or "—",
            T("col_severity"): r["severity"],
        } for r in reversed(rows)])
        st.dataframe(feed.style.map(_sev_style, subset=[T("col_severity")]), width="stretch",
                     hide_index=True, height=min(420, 38 + 35 * len(feed)))

    live_soc()

    st.divider()
    st.subheader("📊 " + T("soc_analytics"))
    st.caption(source_opts[source])

    logs, sessions, creds = load_logs(source), load_sessions(source), load_creds(source)
    result = load_eval(source)

    if logs.empty:
        st.info(T("no_data"))
    else:
        alerts = logs[logs["severity"].isin(config.ALERT_SEVERITIES)]
        tabs = st.tabs([T("tab_overview"), T("tab_mitre"), T("tab_compare"), T("tab_method"),
                        T("tab_logs"), T("tab_export")])

        # ------------------------------------------------------------------ Umumiy ko'rinish
        with tabs[0]:
            c = st.columns(5)
            kpi_card(c[0], T("sessions"), f"{len(sessions):,}")
            kpi_card(c[1], T("alerts"), f"{len(alerts):,}",
                     f"critical: {(alerts['severity'] == 'critical').sum():,}")
            kpi_card(c[2], T("canary_hits"), f"{int(logs['is_canary_triggered'].sum()):,}")
            kpi_card(c[3], T("credentials"), f"{len(creds):,}",
                     f"unique: {creds[['username', 'password']].drop_duplicates().shape[0] if not creds.empty else 0}")
            kpi_card(c[4], T("commands"), f"{(logs['event_type'] == 'command').sum():,}")
            st.write("")

            left, right = st.columns([2, 1])
            span = (logs["ts"].max() - logs["ts"].min()) / 3600
            freq = "1h" if span > 12 else ("10min" if span > 2 else "1min")
            tl = logs.groupby([pd.Grouper(key="time", freq=freq), "severity"]).size().reset_index(name="n")
            fig = px.bar(tl, x="time", y="n", color="severity", color_discrete_map=SEV_COLORS,
                         category_orders={"severity": SEV_ORDER}, template=TEMPLATE, title=T("timeline"))
            fig.update_layout(height=360, bargap=0.05, legend_title=None, margin=dict(t=50, b=10))
            left.plotly_chart(fig, width="stretch")

            proto = logs.groupby("protocol").size().reset_index(name="n")
            fig = px.pie(proto, names="protocol", values="n", hole=0.55, template=TEMPLATE,
                         title=T("by_protocol"), color_discrete_sequence=["#4f8cff", "#2fbf71"])
            fig.update_layout(height=360, margin=dict(t=50, b=10))
            right.plotly_chart(fig, width="stretch")

            l2, r2 = st.columns(2)
            sev = logs.groupby(["honeypot_mode", "severity"]).size().reset_index(name="n")
            sev["mode"] = sev["honeypot_mode"].map(MODE_LABEL)
            fig = px.bar(sev, x="severity", y="n", color="mode", barmode="group", template=TEMPLATE,
                         category_orders={"severity": SEV_ORDER}, title=T("by_severity"),
                         color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
            fig.update_layout(height=340, legend_title=None, margin=dict(t=50, b=10))
            l2.plotly_chart(fig, width="stretch")

            top = alerts.groupby("src_ip").size().nlargest(10).reset_index(name="n").sort_values("n")
            fig = px.bar(top, x="n", y="src_ip", orientation="h", template=TEMPLATE, title=T("top_ips"),
                         color_discrete_sequence=["#e5484d"])
            fig.update_layout(height=340, margin=dict(t=50, b=10), yaxis_title=None)
            r2.plotly_chart(fig, width="stretch")

        # ------------------------------------------------------------------ MITRE ATT&CK
        with tabs[1]:
            m = alerts.dropna(subset=["mitre_id"]).copy()
            if m.empty:
                st.info(T("no_data"))
            else:
                m["technique"] = m["mitre_id"] + " · " + m["mitre_id"].map(lambda x: TECHNIQUES.get(x, ("?",))[0])
                m["mode"] = m["honeypot_mode"].map(MODE_LABEL)
                cnt = m.groupby(["technique", "mode"]).size().reset_index(name="n")
                order = cnt.groupby("technique")["n"].sum().sort_values().index.tolist()
                fig = px.bar(cnt, x="n", y="technique", color="mode", orientation="h", barmode="group",
                             template=TEMPLATE, title=T("mitre_techniques"), category_orders={"technique": order},
                             color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                fig.update_layout(height=max(420, 34 * len(order)), legend_title=None, yaxis_title=None,
                                  margin=dict(t=50, b=10))
                st.plotly_chart(fig, width="stretch")

                a, b = st.columns(2)
                sun = m.groupby(["tactic", "mitre_id"]).size().reset_index(name="n")
                fig = px.sunburst(sun, path=["tactic", "mitre_id"], values="n", template=TEMPLATE,
                                  title=T("mitre_tactics"), color_discrete_sequence=px.colors.qualitative.Bold)
                fig.update_layout(height=480, margin=dict(t=50, b=10))
                a.plotly_chart(fig, width="stretch")

                heat = m.pivot_table(index="mitre_id", columns="mode", values="id", aggfunc="count", fill_value=0)
                fig = px.imshow(heat, text_auto=True, aspect="auto", template=TEMPLATE, title=T("mitre_heatmap"),
                                color_continuous_scale="Blues")
                fig.update_layout(height=480, margin=dict(t=50, b=10), coloraxis_showscale=False)
                b.plotly_chart(fig, width="stretch")

        # ------------------------------------------------------------------ Taqqoslash
        with tabs[2]:
            if not result:
                st.info(T("no_eval"))
            else:
                mt, mh = result["modes"][config.MODE_TRADITIONAL], result["modes"][config.MODE_HYBRID]
                st.caption(f"n = {mt['n_runs']} / {mh['n_runs']} {T('runs')} · {source_opts[source]}")
                cols = st.columns(5)
                spec = [("kpi_mttd", "mttd_ms", "{:,.0f}", False), ("kpi_depth", "interaction_depth", "{:.2f}", True),
                        ("kpi_dsr", "dsr", "pct", True), ("kpi_fpr", "fpr", "pct", False),
                        ("kpi_ei", "effectiveness_index", "{:.1f}", True)]
                for col, (label, key, fmt, higher) in zip(cols, spec):
                    f = (lambda v: f"{100 * v:.1f}%") if fmt == "pct" else (lambda v, f=fmt: f.format(v))
                    delta = mh[key] - mt[key]
                    dtext = (f"{100 * delta:+.1f} pp" if fmt == "pct" else f"{delta:+,.1f}") + " vs Traditional"
                    col.metric(f"{T(label)} — AI-Hybrid", f(mh[key]), dtext,
                               delta_color="normal" if higher else "inverse")
                    col.caption(f"Traditional: {f(mt[key])}")

                a, b = st.columns([1, 1])
                ax_t, ax_h = evaluator.radar_axes(mt), evaluator.radar_axes(mh)
                cats = list(ax_t)
                fig = go.Figure()
                for mode, axes in [(config.MODE_TRADITIONAL, ax_t), (config.MODE_HYBRID, ax_h)]:
                    fig.add_trace(go.Scatterpolar(r=list(axes.values()) + [list(axes.values())[0]],
                                                  theta=cats + [cats[0]], fill="toself", name=MODE_LABEL[mode],
                                                  line_color=MODE_COLORS[mode], opacity=0.75))
                fig.update_layout(template=TEMPLATE, title=T("radar"), height=460,
                                  polar=dict(radialaxis=dict(range=[0, 100])), margin=dict(t=60, b=20))
                a.plotly_chart(fig, width="stretch")

                rows = []
                for key, label, kcount, kn in [("detection_rate", T("kpi_dr"), "detected", "n_attack"),
                                               ("dsr", T("kpi_dsr"), "deceived", "n_interactive"),
                                               ("fpr", T("kpi_fpr"), "false_positives", "n_benign"),
                                               ("canary_detection_rate", T("kpi_canary"), "canary_detected",
                                                "n_canary_runs")]:
                    for mode, kp in [(config.MODE_TRADITIONAL, mt), (config.MODE_HYBRID, mh)]:
                        lo, hi = evaluator.wilson_ci(kp[kcount], kp[kn])
                        v = kp[key]
                        rows.append({"metric": label, "mode": MODE_LABEL[mode], "value": 100 * v,
                                     "err_plus": 100 * (hi - v), "err_minus": 100 * (v - lo)})
                bar_df = pd.DataFrame(rows)
                fig = px.bar(bar_df, x="metric", y="value", color="mode", barmode="group", template=TEMPLATE,
                             error_y="err_plus", error_y_minus="err_minus", title=f"% · {T('ci95')}",
                             color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                fig.update_layout(height=460, legend_title=None, xaxis_title=None, yaxis_range=[0, 105],
                                  margin=dict(t=60, b=20))
                b.plotly_chart(fig, width="stretch")

                st.subheader(T("kpi_table"))
                kdf = pd.DataFrame(evaluator.kpi_rows(result)).rename(columns={
                    "metric": T("metric"), "traditional": "Traditional", "ai_hybrid": "AI-Hybrid",
                    "better": T("better")})
                st.dataframe(kdf, width="stretch", hide_index=True)

                c1, c2 = st.columns(2)
                sig = [{"KPI": k, "Traditional": round(v["traditional"], 4), "AI-Hybrid": round(v["ai_hybrid"], 4),
                        "stat": round(v["z"], 3), "p-value": f"{v['p_value']:.2e}", "test": v["test"]}
                       for k, v in result["comparison"].items() if "p_value" in v]
                c1.markdown(f"**{T('significance')}**")
                c1.dataframe(pd.DataFrame(sig), width="stretch", hide_index=True)
                paired = result.get("paired") or {}
                if paired.get("n_pairs"):
                    c1.markdown(f"**{T('paired_tests')}** · {paired['n_pairs']} {T('runs')}")
                    prow = [{"KPI": k, T("only_hybrid"): paired[k]["only_hybrid"],
                             T("only_traditional"): paired[k]["only_traditional"],
                             "p-value (McNemar)": f"{paired[k]['p_value']:.2e}"}
                            for k in ("detection_rate", "fpr", "dsr", "canary_detection_rate")]
                    mc = paired["mttd_common_ms"]
                    if mc["n"] >= 2:
                        prow.append({"KPI": f"MTTD, n={mc['n']} (ms)", T("only_hybrid"): round(mc["ai_hybrid"]),
                                     T("only_traditional"): round(mc["traditional"]),
                                     "p-value (McNemar)": f"{mc['p_value']:.2e} (paired t)"})
                    c1.dataframe(pd.DataFrame(prow), width="stretch", hide_index=True)

                ttd = pd.DataFrame([{"mode": MODE_LABEL[mo], "MTTD (ms)": x}
                                    for mo, kp in [(config.MODE_TRADITIONAL, mt), (config.MODE_HYBRID, mh)]
                                    for x in kp["_ttd"]])
                if not ttd.empty:
                    fig = px.box(ttd, x="mode", y="MTTD (ms)", color="mode", template=TEMPLATE, points="outliers",
                                 color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                    fig.update_layout(height=320, showlegend=False, margin=dict(t=20, b=10), xaxis_title=None)
                    c2.plotly_chart(fig, width="stretch")

                st.subheader(T("scenario_breakdown"))
                sc = pd.DataFrame(result["scenarios"])
                sc["honeypot_mode"] = sc["honeypot_mode"].map(MODE_LABEL)
                for col in ("alert_rate", "deceived_rate", "chain_completion"):
                    sc[col] = (sc[col] * 100).round(1)
                st.dataframe(sc.round(2), width="stretch", hide_index=True)

        # ------------------------------------------------------------------ Metodika
        with tabs[3]:
            st.markdown(f"#### {T('tab_method')}")
            st.markdown(f"- {T('method_intro')}\n- **Traditional:** {T('method_baseline')}\n"
                        f"- **AI-Hybrid:** {T('method_hybrid')}\n- {T('method_attacker')}")
            st.markdown(f"#### {T('formulas')}")
            st.latex(r"\text{Detection Rate} = \frac{TP}{TP + FN} \qquad \text{FPR} = \frac{FP}{FP + TN}")
            st.latex(r"\text{MTTD} = \frac{1}{N_d}\sum_{i=1}^{N_d}\left(t_i^{\,\text{first alert}} - t_i^{\,\text{start}}\right)")
            st.latex(r"\text{Interaction Depth} = \frac{1}{N_a}\sum_{i=1}^{N_a} a_i"
                     r"\qquad a_i = \text{commands} + \text{HTTP requests} + \text{login attempts}")
            st.latex(r"\text{DSR} = \frac{\left|\{\,i \in \text{interactive attacks} : \text{honeypot not identified}\,\}\right|}"
                     r"{\left|\text{interactive attacks}\right|}")
            w = config.EI_WEIGHTS
            st.latex(rf"EI = 100\left({w['detection_rate']}\,DR + {w['deception_success']}\,DSR + "
                     rf"{w['specificity']}\,(1-FPR) + {w['interaction_depth']}\,\min\!\left(1,\tfrac{{D}}{{{config.DEPTH_TARGET}}}\right)"
                     rf" + {w['mttd_score']}\,e^{{-\text{{MTTD}}/{config.MTTD_TAU_MS // 1000}\,\text{{s}}}}\right)")
            st.latex(r"\text{Wilson 95\% CI:}\;\; \frac{\hat p + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat p(1-\hat p)}{n} + "
                     r"\frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}},\quad z = 1.96")
            st.latex(r"z = \frac{\hat p_1 - \hat p_2}{\sqrt{\hat p(1-\hat p)\left(\frac{1}{n_1}+\frac{1}{n_2}\right)}}")
            st.latex(r"\text{McNemar (exact):}\;\; p = 2\sum_{i=0}^{\min(b,c)} \binom{b+c}{i}\, 2^{-(b+c)},"
                     r"\quad b = \text{only AI-Hybrid},\; c = \text{only Traditional}")

        # ------------------------------------------------------------------ Jurnallar
        with tabs[4]:
            f1, f2, f3 = st.columns([1, 1, 2])
            modes_sel = f1.multiselect(T("filter_mode"), config.MODES, default=config.MODES,
                                       format_func=MODE_LABEL.get)
            sev_sel = f2.multiselect(T("filter_severity"), SEV_ORDER, default=["low", "medium", "high", "critical"])
            text = f3.text_input(T("filter_text"))
            view = logs[logs["honeypot_mode"].isin(modes_sel) & logs["severity"].isin(sev_sel)]
            if text:
                view = view[view["payload"].str.contains(text, case=False, na=False, regex=False)]
            st.markdown(f"**{T('logs_title')}** — {len(view):,}")
            st.dataframe(view.sort_values("ts", ascending=False)[
                ["time", "honeypot_mode", "protocol", "src_ip", "event_type", "severity", "mitre_id", "attack_type",
                 "is_canary_triggered", "response_time_ms", "payload"]].head(2000), width="stretch",
                hide_index=True, height=420)

            st.markdown(f"**{T('creds_title')}**")
            if not creds.empty:
                top_creds = creds.groupby(["username", "password", "protocol"]).size().reset_index(name="n") \
                    .sort_values("n", ascending=False).head(30)
                st.dataframe(top_creds, width="stretch", hide_index=True)

        # ------------------------------------------------------------------ Eksport
        with tabs[5]:
            st.markdown(f"#### {T('export_title')}")
            stamp = datetime.now().strftime("%Y%m%d_%H%M")
            e1, e2, e3 = st.columns(3)
            e1.download_button(T("download_logs"),
                               csv_safe(logs.drop(columns=["time"])).to_csv(index=False).encode("utf-8-sig"),
                               f"attack_logs_{stamp}.csv", "text/csv", width="stretch")
            e2.download_button(T("download_sessions"), csv_safe(sessions).to_csv(index=False).encode("utf-8-sig"),
                               f"sessions_{stamp}.csv", "text/csv", width="stretch")
            e3.download_button(T("download_creds"), csv_safe(creds).to_csv(index=False).encode("utf-8-sig"),
                               f"credentials_{stamp}.csv", "text/csv", width="stretch")
            if result:
                e4, e5, _ = st.columns(3)
                e4.download_button(T("download_kpi"),
                                   pd.DataFrame(evaluator.kpi_rows(result)).to_csv(index=False).encode("utf-8-sig"),
                                   f"kpi_comparison_{stamp}.csv", "text/csv", width="stretch")
                e5.download_button(T("download_report"),
                                   json.dumps(evaluator.public_report(result), ensure_ascii=False,
                                              indent=2).encode("utf-8"),
                                   f"evaluation_report_{stamp}.json", "application/json", width="stretch")
