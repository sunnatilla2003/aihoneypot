"""
config.py — loyihaning barcha sozlamalari bitta joyda.
All project settings in one place (ports, credentials, canary files, LLM, UI texts).
"""
import os

# --------------------------------------------------------------------------
# Yo'llar / Paths
# --------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
DB_PATH = os.environ.get("HONEYPOT_DB", os.path.join(DATA_DIR, "honeypot.db"))
SSH_HOST_KEY = os.path.join(DATA_DIR, "ssh_host_ed25519_key")

# --------------------------------------------------------------------------
# Tarmoq / Network
# XAVFSIZLIK: standart holatda faqat shu kompyuter (127.0.0.1).
# SECURITY: by default only localhost. Use 0.0.0.0 ONLY on an isolated VM.
# --------------------------------------------------------------------------
BIND_HOST = os.environ.get("HONEYPOT_BIND", "127.0.0.1")

MODE_HYBRID = "ai_hybrid"
MODE_TRADITIONAL = "traditional"
MODES = [MODE_TRADITIONAL, MODE_HYBRID]

# Asosiy (AI-Hybrid) portlar — spetsifikatsiya bo'yicha
PORTS = {"ssh": 2222, "web": 8080}
# Taqqoslash uchun an'anaviy (Traditional) honeypot portlari
TRADITIONAL_PORTS = {"ssh": 2223, "web": 8081}
DASHBOARD_PORT = 8501


def ports_for(mode):
    return PORTS if mode == MODE_HYBRID else TRADITIONAL_PORTS


# --------------------------------------------------------------------------
# Server va tashkilot identifikatori / Server & organization identity
# --------------------------------------------------------------------------
SERVER_HOSTNAME = "nx-prod-db01"
COMPANY_NAME = "Nexora Logistics"
SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

# Sensor qabul qiladigan (ataylab zaif) login/parollar.
# (login, parol) -> foydalanuvchi turi
ACCEPTED_CREDENTIALS = {
    ("root", "root"): "root",
    ("root", "toor"): "root",
    ("root", "123456"): "root",
    ("admin", "admin123"): "admin",
    ("admin", "admin"): "admin",
    ("ubuntu", "ubuntu"): "ubuntu",
    ("deploy", "Deploy@2026"): "deploy",   # xodim hisobi (zararsiz ssenariy)
}
WEB_ACCEPTED_CREDENTIALS = {("admin", "admin123"), ("manager", "Nexora2026!")}

# --------------------------------------------------------------------------
# Canary (tuzoq) fayllar — ularga tegilsa darhol CRITICAL signal
# Canary tripwire files — any access raises a CRITICAL alert
#
# Yangi fayllar benchmark ssenariylari murojaat qilmaydigan kataloglarda
# (/srv/finance, /opt/it-docs) joylashgan: 300 ssenariyli tajriba natijalari o'zgarmaydi.
# Ichidagi parol, kalit va karta rekvizitlari hech qanday real tizim yoki hisobga ulanmagan.
# --------------------------------------------------------------------------
_VIP_CLIENTS_CSV = (
    "client_id,company,contact,contract_no,contract_value_usd,payment_card,swift,iban_masked,valid_until\n"
    "VIP-1001,Samarqand Agro Export MChJ,D. Rahimov,NX-C-2026-0141,1840000,4278 **** **** 1903,"
    "SAGXUZ22,UZ12 **** **** **** 4417,2027-03-31\n"
    "VIP-1002,Turon Textile Group,M. Usmonova,NX-C-2026-0157,1265500,5614 **** **** 8820,"
    "TRTXUZ2T,UZ47 **** **** **** 0932,2026-12-31\n"
    "VIP-1003,Silk Way Cargo Partners,A. Karimov,NX-C-2026-0163,2310000,4169 **** **** 2275,"
    "SWCPKZKA,KZ86 **** **** **** 5510,2027-06-30\n"
    "VIP-1004,Farg'ona Auto Components,S. Nazarov,NX-C-2026-0178,980400,5440 **** **** 6631,"
    "FACMUZ2F,UZ09 **** **** **** 7726,2027-01-15\n"
    "VIP-1005,Caspian Grain Trading,R. Abenov,NX-C-2026-0184,1572300,4405 **** **** 1188,"
    "CGTRKZKX,KZ31 **** **** **** 2049,2026-11-30\n"
    "VIP-1006,Buxoro Pharm Distribution,N. Sobirova,NX-C-2026-0192,734900,4278 **** **** 5096,"
    "BPDSUZ2B,UZ63 **** **** **** 8814,2027-09-30\n"
)

_IT_ADMIN_NOTES = (
    "NEXORA LOGISTICS — IT DEPARTMENT / INTERNAL\n"
    "Owner: infra-team@nexora.uz      Last edit: 2026-11-26 18:42\n"
    "------------------------------------------------------------\n"
    "1) Production DB server nx-prod-db01 (10.20.0.11)\n"
    "   SSH port moved 22 -> 2222 after the October scan wave.\n"
    "   Temporary admin access until the IAM migration is finished:\n"
    "       login: admin\n"
    "       password: admin123\n"
    "   TODO: rotate before 2026-12-01 (ticket INFRA-3381).\n"
    "\n"
    "2) Backup server nx-bkp-01 (10.20.0.15)\n"
    "   Nightly dumps: /srv/backup  (cron 02:30, user 'backup')\n"
    "   DB credentials file kept next to the dumps: prod_db_credentials.env\n"
    "\n"
    "3) Finance export share: /srv/finance (VIP contracts, payment data)\n"
    "   Access only via Operations Control Panel -> VIP Clients.\n"
    "\n"
    "4) Backup schedule (nx-bkp-01, 10.20.0.15)\n"
    "   Job                  When            Target                         Retention\n"
    "   pg_dump nexora_prod  daily 02:30     /srv/backup/db/                14 days\n"
    "   /srv/finance rsync   daily 03:15     nx-bkp-01:/vault/finance/      30 days\n"
    "   full VM snapshot     Sun   04:00     nx-bkp-01:/vault/snapshots/    8 weeks\n"
    "   offsite copy (S3)    1st of month    s3://nx-archive-tash/          12 months\n"
    "   Restore test: every 2nd Friday, owner: infra on-call.\n"
)

# --------------------------------------------------------------------------
# Yuklar reestri (portal "Yukni kuzatish" qidiruvi) / Shipment registry
# --------------------------------------------------------------------------
SHIPMENTS = {
    "NX-402": {"status": {"uz": "Yo'lda", "en": "In transit"}, "progress": 0.62,
               "route": "Toshkent → Olmaota", "route_en": "Tashkent → Almaty",
               "location": {"uz": "Qordoy chegara posti (KZ)", "en": "Korday border post (KZ)"},
               "vehicle": "NX-TR-118", "weight": "18,4 t", "cargo": {"uz": "Paxta tolasi", "en": "Cotton fiber"},
               "eta": "2026-12-01"},
    "NX-819": {"status": {"uz": "Bojxona rasmiylashtiruvida", "en": "Customs clearance"}, "progress": 0.35,
               "route": "Samarqand → Mersin (TR)", "route_en": "Samarkand → Mersin (TR)",
               "location": {"uz": "Olot bojxona terminali", "en": "Olot customs terminal"},
               "vehicle": "NX-TR-204", "weight": "22,1 t", "cargo": {"uz": "Quritilgan meva", "en": "Dried fruit"},
               "eta": "2026-12-06"},
    "NX-905": {"status": {"uz": "Yetkazildi", "en": "Delivered"}, "progress": 1.0,
               "route": "Toshkent → Moskva", "route_en": "Tashkent → Moscow",
               "location": {"uz": "Qabul qilindi: Moskva, Podolsk ombori", "en": "Received: Moscow, Podolsk warehouse"},
               "vehicle": "NX-TR-077", "weight": "16,8 t", "cargo": {"uz": "Avtomobil ehtiyot qismlari",
                                                                     "en": "Auto components"},
               "eta": "2026-11-24"},
}

CANARY_FILES = {
    "prod_db_credentials.env": {
        "paths": ["/home/admin/prod_db_credentials.env", "/srv/backup/prod_db_credentials.env"],
        "mitre_id": "T1552.001",
        "content": (
            "# Production PostgreSQL — DO NOT COMMIT\n"
            "DB_HOST=10.20.0.15\nDB_PORT=5432\nDB_NAME=nexora_prod\n"
            "DB_USER=nx_app\nDB_PASSWORD=Pg!Nx_Prod_2026#7731\n"
            "AWS_ACCESS_KEY_ID=AKIA4NXR7Q2LOGS6T01M\n"
            "AWS_SECRET_ACCESS_KEY=q7Rz2VwKp9Lm4Tx8Bn3Hc6Yd1Fg5Js0Ae2Ui7Ko4\n"
        ),
    },
    "salary_2026.xlsx": {
        "paths": ["/root/salary_2026.xlsx", "/srv/backup/salary_2026.xlsx"],
        "mitre_id": "T1005",
        "content": "PK\x03\x04[binary xlsx data: salary_2026 — 214 employees]\n",
    },
    "vip_clients_cards_2026.csv": {
        "paths": ["/srv/finance/vip_clients_cards_2026.csv"],
        "mitre_id": "T1005",
        "content": _VIP_CLIENTS_CSV,
    },
    "it_admin_secret_notes.txt": {
        "paths": ["/opt/it-docs/it_admin_secret_notes.txt"],
        "mitre_id": "T1552.001",
        "content": _IT_ADMIN_NOTES,
    },
}

# --------------------------------------------------------------------------
# Aniqlash chegaralari / Detection thresholds
# --------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 3        # (IP, login) bo'yicha xato urinishlar
BRUTE_FORCE_WINDOW_SEC = 300
CREDENTIAL_STUFFING_USERS = 4    # bitta IP dan turli loginlar soni
WEB_SESSION_IDLE_SEC = 600
ALERT_SEVERITIES = ("low", "medium", "high", "critical")   # "info" signal hisoblanmaydi
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# --------------------------------------------------------------------------
# LLM (ixtiyoriy) / optional LLM — kalit bo'lmasa offline deterministik rejim
# --------------------------------------------------------------------------
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")

# SOC paneliga kirish kaliti (Streamlit Cloud: Settings -> Secrets da SOC_ACCESS_KEY = "..." bilan almashtiring)
SOC_ACCESS_KEY = os.environ.get("SOC_ACCESS_KEY", "nexora-soc-2026")
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini")
LLM_TIMEOUT_SEC = 8
LLM_MAX_OUTPUT_CHARS = 2000

# --------------------------------------------------------------------------
# Samaradorlik indeksi og'irliklari / Effectiveness Index weights (sum = 1)
# --------------------------------------------------------------------------
EI_WEIGHTS = {
    "detection_rate": 0.30,
    "deception_success": 0.20,
    "specificity": 0.20,       # 1 - FPR
    "interaction_depth": 0.15,
    "mttd_score": 0.15,
}
DEPTH_TARGET = 15          # shuncha harakat = 100% chuqurlik
MTTD_TAU_MS = 60_000       # MTTD balli: exp(-MTTD / tau)

# --------------------------------------------------------------------------
# Interfeys tarjimalari / UI translations (UZ / EN)
# --------------------------------------------------------------------------
TRANSLATIONS = {
    "uz": {
        "app_title": "SOC Xavfsizlik va Tahdidlar Monitoringi",
        "app_subtitle": "Nexora Logistics — Enterprise Security & SOC Platform  ·  "
                        "AI-Adaptiv Gibrid Honeypot sensorlari asosida",
        "language": "Til",
        "data_source": "Ma'lumot manbai",
        "source_all": "Hammasi",
        "source_live": "Jonli (live)",
        "source_benchmark": "Benchmark (boshqariladigan tajriba)",
        "controls": "Boshqaruv",
        "run_live_sim": "▶ Avtomatik hujum ssenariylarini yuborish",
        "live_runs": "Ssenariylar soni (har bir rejim uchun)",
        "seed_benchmark": "Benchmark ma'lumotlarini yaratish",
        "benchmark_runs": "Benchmark ssenariylari soni",
        "reset_db": "Bazani tozalash",
        "confirm_reset": "Ha, barcha ma'lumotlarni o'chirish",
        "refresh": "Yangilash",
        "servers_down": "SSH/HTTP sensorlari ishlamayapti. Ularni terminalda ishga tushiring: python main.py run",
        "sim_running": "Ssenariylar yuborilmoqda...",
        "sim_done": "Ssenariylar yakunlandi",
        "bench_done": "Benchmark ma'lumotlari yaratildi",
        "reset_done": "Baza tozalandi",
        "server_status": "Sensorlar holati",
        "online": "ishlayapti",
        "offline": "o'chiq",
        "tab_overview": "Umumiy ko'rinish",
        "tab_mitre": "MITRE ATT&CK",
        "tab_compare": "Taqqoslash",
        "tab_method": "Metodika",
        "tab_logs": "Jurnallar",
        "tab_export": "Eksport",
        "sessions": "Sessiyalar",
        "alerts": "Signallar",
        "canary_hits": "Canary ishlashi",
        "credentials": "Ushlangan parollar",
        "commands": "Buyruqlar",
        "timeline": "Hodisalar vaqt bo'yicha",
        "by_severity": "Xavflilik darajasi bo'yicha",
        "by_protocol": "Protokol bo'yicha",
        "top_ips": "Eng faol manbalar (IP)",
        "mitre_techniques": "MITRE texnikalari bo'yicha signallar",
        "mitre_tactics": "Taktika → Texnika",
        "mitre_heatmap": "Texnika × Honeypot rejimi",
        "kpi_table": "5 asosiy KPI: Traditional vs AI-Hybrid",
        "radar": "Radar taqqoslash (normallashtirilgan, 0–100)",
        "kpi_mttd": "MTTD (ms)",
        "kpi_depth": "O'zaro ta'sir chuqurligi",
        "kpi_dsr": "Aldash muvaffaqiyati (%)",
        "kpi_fpr": "Yolg'on signal (FPR, %)",
        "kpi_ei": "Samaradorlik indeksi (0–100)",
        "kpi_dr": "Aniqlash darajasi (%)",
        "kpi_canary": "Canary aniqlash (%)",
        "metric": "Ko'rsatkich",
        "better": "Yaxshiroq",
        "significance": "Statistik ahamiyatlilik (ikki ulush z-testi)",
        "paired_tests": "Juftlangan testlar (McNemar)",
        "only_hybrid": "Faqat AI-Hybrid",
        "only_traditional": "Faqat Traditional",
        "scenario_breakdown": "Ssenariylar bo'yicha natija",
        "no_data": "Ma'lumot yo'q. Chap paneldan benchmark yarating yoki korporativ portalda harakat qiling.",
        "no_eval": "Baholash uchun benchmark yoki jonli ssenariylar ma'lumotlari kerak.",
        "logs_title": "Hujum jurnali",
        "filter_mode": "Rejim",
        "filter_severity": "Xavflilik",
        "filter_text": "Matn bo'yicha qidirish",
        "creds_title": "Ushlangan login/parollar",
        "export_title": "Ma'lumotlarni yuklab olish",
        "download_logs": "Hujum jurnali (CSV)",
        "download_sessions": "Sessiyalar (CSV)",
        "download_creds": "Parollar (CSV)",
        "download_kpi": "KPI jadvali (CSV)",
        "download_report": "To'liq hisobot (JSON)",
        "method_intro": "Baholash metodikasi: bir xil hujum ssenariylari ikkala honeypot'ga yuboriladi, "
                        "hujum generatori har bir ssenariyning haqiqiy turini (ground truth) yozib boradi.",
        "method_baseline": "Traditional (an'anaviy) honeypot: statik javoblar, holatsiz terminal, "
                           "canary fayllar yo'q, har bir xato login va har bir buyruq — signal, "
                           "imzolar bir marta URL-dekodlangan matnda, harf sezgir holda tekshiriladi.",
        "method_hybrid": "AI-Hybrid honeypot: holatli Ubuntu 22.04 emulyatori, canary tuzoq fayllar, "
                         "LLM (yoki offline deterministik) javoblar, kontekstli MITRE klassifikatori "
                         "(3 bosqichli dekodlash, brute-force chegarasi; buyruq faqat zararli qoidaga mos "
                         "kelsa signal beradi, oddiy ma'muriy buyruqlar standart holatda signal emas). "
                         "Benchmark offline deterministik rejimda o'tkaziladi (LLM o'chiq).",
        "method_attacker": "Hujumchi modeli: interaktiv hujumchi honeypot'ni aniqlash testlarini o'tkazadi "
                           "(holat izchilligi, fayl yozish/o'qish, keng tarqalgan dasturlar, OS versiyasi). "
                           "Test muvaffaqiyatsiz bo'lsa — hujumchi chiqib ketadi.",
        "formulas": "Formulalar",
        "mode_traditional": "Traditional",
        "mode_ai_hybrid": "AI-Hybrid",
        "llm_status": "LLM holati",
        "llm_on": "OpenAI API ulangan",
        "llm_off": "Offline deterministik rejim",
        "ci95": "95% ishonch oralig'i",
        "runs": "ssenariy",
        "recent_events": "So'nggi hodisalar (har 5 soniyada yangilanadi)",
        # ---- Bosh bo'limlar
        "tab_portal": "🌐 Nexora Logistics — Korporativ Portal",
        "tab_soc": "🛡️ SOC Xavfsizlik va Tahdidlar Monitoringi",
        "sensor_portal": "Korporativ portal sensori",
        "ext_sensors": "SSH/HTTP sensorlari",
        # ---- Korporativ portal
        "portal_brand": "Nexora Logistics",
        "portal_tagline": "Yuk tashish va logistika boshqaruv tizimi",
        "portal_nav": "Bosh sahifa  ·  Yukni kuzatish  ·  Xizmatlar  ·  Bojxona  ·  Xodimlar portali",
        "portal_hero": "Markaziy Osiyo bo'ylab ishonchli yuk tashish",
        "portal_hero_text": "140+ yuk mashinasi, 6 ta bojxona ombori va 24/7 dispetcherlik xizmati. "
                            "Yukingizni real vaqtda kuzating.",
        "portal_stat1": "Faol yuklar",
        "portal_stat2": "Omborlar",
        "portal_stat3": "Mijozlar",
        "track_title": "📦 Yuk holatini tekshirish",
        "track_label": "Tracking ID",
        "track_placeholder": "Masalan: NX-402, NX-819, NX-905",
        "track_button": "Kuzatish",
        "track_empty": "Tracking ID raqamini kiriting.",
        "track_found": "Yuk **{tid}** — yo'lda. Joriy joylashuv: Toshkent markaziy terminali. "
                       "Taxminiy yetkazish: 2 kun.",
        "track_route": "Yo'nalish: Toshkent → Olmaota  ·  Transport: NX-TR-118  ·  Og'irligi: 18,4 t",
        "db_error": "Ma'lumotlar bazasi xatosi",
        "track_notfound": "**{tid}** raqamli yuk topilmadi. Raqamni tekshirib, qayta urinib ko'ring.",
        "trk_status": "Holat",
        "trk_route": "Yo'nalish",
        "trk_location": "Joriy joylashuv",
        "trk_vehicle": "Transport",
        "trk_weight": "Og'irligi",
        "trk_cargo": "Yuk turi",
        "trk_eta": "Yetkazish sanasi",
        "login_title": "🔐 Xodimlar uchun kirish (Staff Portal)",
        "login_user": "Login",
        "login_pass": "Parol",
        "login_button": "Kirish",
        "login_failed": "Login yoki parol noto'g'ri.",
        "login_note": "Faqat vakolatli xodimlar uchun. Barcha harakatlar qayd etiladi.",
        "ops_title": "Operations Control Panel",
        "ops_welcome": "Tizimga kirildi: **{user}**  ·  Rol: Operations Manager",
        "logout": "Chiqish",
        "ops_sec_backup": "💾 Zaxira nusxalar (Backup Manager)",
        "ops_sec_clients": "💳 VIP Mijozlar va To'lovlar",
        "ops_sec_notes": "📝 IT Bo'limi Eslatmalari",
        "backup_intro": "Tungi zaxira nusxalar · nx-bkp-01:/srv/backup",
        "col_file": "Fayl",
        "col_size": "Hajmi",
        "col_created": "Yaratilgan",
        "download": "Yuklab olish",
        "clients_intro": "Yirik korporativ mijozlar shartnomalari va to'lov rekvizitlari (2026)",
        "export_csv": "⬇ Eksport (CSV)",
        "notes_intro": "IT bo'limining ichki texnik eslatmalari",
        "notes_item": "Infra eslatmasi — SSH port, zaxira server, vaqtinchalik kirish (26.11.2026)",
        "notes_open": "Eslatmani ochish",
        "notes_download": "Faylni yuklab olish",
        "file_ready": "Fayl tayyor: {name}",
        # ---- SOC: jonli kuzatuv
        "killchain_title": "Real-vaqt Hujum Zanjiri — Live Kill-Chain Monitor",
        "kc_stage1": "Tashqi razvedka / SQL Probe",
        "kc_stage2": "Ruxsatsiz autentifikatsiya",
        "kc_stage3": "Ichki resurslarni ko'zdan kechirish",
        "kc_stage4": "Maxfiy faylga murojaat / CANARY ALERT",
        "kc_idle": "faol emas",
        "kc_active": "FAOL",
        "feed_csv": "⬇ Jurnal (CSV)",
        "feed_json": "⬇ Jurnal (JSON)",
        "soc_status_ok": "Tahdid aniqlanmagan",
        "soc_status_hit": "Faol hujum kuzatilmoqda",
        "m_events": "Hodisalar",
        "m_critical": "Kritik",
        "m_canary": "Canary signallari",
        "m_stage": "Zanjir bosqichi",
        "kc_waiting": "kuzatilmoqda",
        "kc_session": "Kuzatilayotgan manba",
        "kc_events": "ta hodisa",
        "kc_none": "Hozircha faol hujum qayd etilmagan. Sensorlar kuzatuv rejimida.",
        "kc_alert": "KRITIK: maxfiy faylga murojaat qilindi — {name} ({mitre})",
        "live_feed": "Jonli hodisalar oqimi (har 3 soniyada yangilanadi)",
        "col_time": "Vaqt",
        "col_ip": "Manba IP",
        "col_proto": "Protokol",
        "col_event": "Hodisa",
        "col_payload": "Kiritilgan ma'lumot (payload)",
        "col_mitre": "MITRE",
        "col_technique": "Texnika",
        "col_severity": "Xavf darajasi",
        "soc_analytics": "Tahlil va baholash",
        "reset_live": "Jonli kuzatuvni tozalash",
        "reset_live_done": "Jonli hodisalar tozalandi",
    },
    "en": {
        "app_title": "SOC Security & Threat Monitoring",
        "app_subtitle": "Nexora Logistics — Enterprise Security & SOC Platform  ·  "
                        "powered by AI-Adaptive Hybrid Honeypot sensors",
        "language": "Language",
        "data_source": "Data source",
        "source_all": "All",
        "source_live": "Live",
        "source_benchmark": "Benchmark (controlled experiment)",
        "controls": "Controls",
        "run_live_sim": "▶ Send automated attack scenarios",
        "live_runs": "Scenarios per honeypot mode",
        "seed_benchmark": "Generate benchmark data",
        "benchmark_runs": "Benchmark scenarios",
        "reset_db": "Clear database",
        "confirm_reset": "Yes, delete all data",
        "refresh": "Refresh",
        "servers_down": "SSH/HTTP sensors are not running. Start them in a terminal: python main.py run",
        "sim_running": "Sending scenarios...",
        "sim_done": "Scenarios completed",
        "bench_done": "Benchmark data generated",
        "reset_done": "Database cleared",
        "server_status": "Sensor status",
        "online": "online",
        "offline": "offline",
        "tab_overview": "Overview",
        "tab_mitre": "MITRE ATT&CK",
        "tab_compare": "Comparison",
        "tab_method": "Methodology",
        "tab_logs": "Logs",
        "tab_export": "Export",
        "sessions": "Sessions",
        "alerts": "Alerts",
        "canary_hits": "Canary triggers",
        "credentials": "Captured credentials",
        "commands": "Commands",
        "timeline": "Events over time",
        "by_severity": "By severity",
        "by_protocol": "By protocol",
        "top_ips": "Most active sources (IP)",
        "mitre_techniques": "Alerts by MITRE technique",
        "mitre_tactics": "Tactic → Technique",
        "mitre_heatmap": "Technique × Honeypot mode",
        "kpi_table": "5 core KPIs: Traditional vs AI-Hybrid",
        "radar": "Radar comparison (normalised, 0–100)",
        "kpi_mttd": "MTTD (ms)",
        "kpi_depth": "Interaction depth",
        "kpi_dsr": "Deception success rate (%)",
        "kpi_fpr": "False positive rate (%)",
        "kpi_ei": "Effectiveness index (0–100)",
        "kpi_dr": "Detection rate (%)",
        "kpi_canary": "Canary detection (%)",
        "metric": "Metric",
        "better": "Better",
        "significance": "Statistical significance (two-proportion z-test)",
        "paired_tests": "Paired tests (McNemar)",
        "only_hybrid": "Only AI-Hybrid",
        "only_traditional": "Only Traditional",
        "scenario_breakdown": "Results by scenario",
        "no_data": "No data yet. Generate benchmark data from the sidebar or interact with the corporate portal.",
        "no_eval": "Evaluation needs benchmark or live scenario data.",
        "logs_title": "Attack log",
        "filter_mode": "Mode",
        "filter_severity": "Severity",
        "filter_text": "Search text",
        "creds_title": "Captured usernames/passwords",
        "export_title": "Download data",
        "download_logs": "Attack log (CSV)",
        "download_sessions": "Sessions (CSV)",
        "download_creds": "Credentials (CSV)",
        "download_kpi": "KPI table (CSV)",
        "download_report": "Full report (JSON)",
        "method_intro": "Evaluation method: identical attack scenarios are sent to both honeypots; "
                        "the attack generator records the ground-truth type of every scenario.",
        "method_baseline": "Traditional honeypot: static responses, stateless shell, no canary files, "
                           "every failed login and every command is an alert, signatures are matched "
                           "case-sensitively against the URL decoded once.",
        "method_hybrid": "AI-Hybrid honeypot: stateful Ubuntu 22.04 emulator, canary tripwire files, "
                         "LLM (or offline deterministic) responses, context-aware MITRE classifier "
                         "(3-pass decoding, brute-force threshold; a command alerts only if it matches a "
                         "malicious rule, routine admin commands are not alerts by default). "
                         "The benchmark runs in offline deterministic mode (LLM off).",
        "method_attacker": "Attacker model: an interactive attacker runs honeypot-fingerprinting checks "
                           "(state consistency, file write/read, common binaries, OS version). "
                           "If a check fails, the attacker leaves.",
        "formulas": "Formulas",
        "mode_traditional": "Traditional",
        "mode_ai_hybrid": "AI-Hybrid",
        "llm_status": "LLM status",
        "llm_on": "OpenAI API connected",
        "llm_off": "Offline deterministic mode",
        "ci95": "95% confidence interval",
        "runs": "scenarios",
        "recent_events": "Recent events (refreshes every 5 seconds)",
        # ---- Main sections
        "tab_portal": "🌐 Nexora Logistics — Corporate Portal",
        "tab_soc": "🛡️ SOC Security & Threat Monitoring",
        "sensor_portal": "Corporate portal sensor",
        "ext_sensors": "SSH/HTTP sensors",
        # ---- Corporate portal
        "portal_brand": "Nexora Logistics",
        "portal_tagline": "Freight & Logistics Management System",
        "portal_nav": "Home  ·  Shipment tracking  ·  Services  ·  Customs  ·  Staff portal",
        "portal_hero": "Reliable freight across Central Asia",
        "portal_hero_text": "140+ trucks, 6 bonded warehouses and a 24/7 dispatch team. "
                            "Track your shipment in real time.",
        "portal_stat1": "Active shipments",
        "portal_stat2": "Warehouses",
        "portal_stat3": "Clients",
        "track_title": "📦 Shipment status lookup",
        "track_label": "Tracking ID",
        "track_placeholder": "e.g. NX-402, NX-819, NX-905",
        "track_button": "Track",
        "track_empty": "Enter a tracking ID.",
        "track_found": "Shipment **{tid}** — in transit. Current location: Tashkent central terminal. "
                       "Estimated delivery: 2 days.",
        "track_route": "Route: Tashkent → Almaty  ·  Vehicle: NX-TR-118  ·  Weight: 18.4 t",
        "db_error": "Database error",
        "track_notfound": "Shipment **{tid}** was not found. Check the number and try again.",
        "trk_status": "Status",
        "trk_route": "Route",
        "trk_location": "Current location",
        "trk_vehicle": "Vehicle",
        "trk_weight": "Weight",
        "trk_cargo": "Cargo",
        "trk_eta": "Delivery date",
        "login_title": "🔐 Staff sign-in (Staff Portal)",
        "login_user": "Username",
        "login_pass": "Password",
        "login_button": "Sign in",
        "login_failed": "Invalid username or password.",
        "login_note": "Authorized personnel only. All activity is monitored.",
        "ops_title": "Operations Control Panel",
        "ops_welcome": "Signed in as **{user}**  ·  Role: Operations Manager",
        "logout": "Sign out",
        "ops_sec_backup": "💾 Backups (Backup Manager)",
        "ops_sec_clients": "💳 VIP Clients & Payments",
        "ops_sec_notes": "📝 IT Department Notes",
        "backup_intro": "Nightly backups · nx-bkp-01:/srv/backup",
        "col_file": "File",
        "col_size": "Size",
        "col_created": "Created",
        "download": "Download",
        "clients_intro": "Key corporate client contracts and payment details (2026)",
        "export_csv": "⬇ Export (CSV)",
        "notes_intro": "Internal technical notes of the IT department",
        "notes_item": "Infra note — SSH port, backup server, temporary access (26.11.2026)",
        "notes_open": "Open note",
        "notes_download": "Download file",
        "file_ready": "File ready: {name}",
        # ---- SOC: live tracking
        "killchain_title": "Live Kill-Chain Monitor",
        "kc_stage1": "External recon / SQL Probe",
        "kc_stage2": "Unauthorized authentication",
        "kc_stage3": "Internal resource discovery",
        "kc_stage4": "Sensitive file access / CANARY ALERT",
        "kc_idle": "idle",
        "kc_active": "ACTIVE",
        "feed_csv": "⬇ Log (CSV)",
        "feed_json": "⬇ Log (JSON)",
        "soc_status_ok": "No active threat",
        "soc_status_hit": "Active attack in progress",
        "m_events": "Events",
        "m_critical": "Critical",
        "m_canary": "Canary alerts",
        "m_stage": "Kill-chain stage",
        "kc_waiting": "watching",
        "kc_session": "Tracked source",
        "kc_events": "events",
        "kc_none": "No active attack recorded yet. Sensors are in monitoring mode.",
        "kc_alert": "CRITICAL: sensitive file accessed — {name} ({mitre})",
        "live_feed": "Live event stream (refreshes every 3 seconds)",
        "col_time": "Time",
        "col_ip": "Source IP",
        "col_proto": "Protocol",
        "col_event": "Event",
        "col_payload": "Payload",
        "col_mitre": "MITRE",
        "col_technique": "Technique",
        "col_severity": "Severity",
        "soc_analytics": "Analytics & evaluation",
        "reset_live": "Clear live tracking",
        "reset_live_done": "Live events cleared",
    },
}


def t(key, lang="uz"):
    """Tarjima: t('alerts', 'en') -> 'Alerts'."""
    return TRANSLATIONS.get(lang, TRANSLATIONS["en"]).get(key, key)
    SOC_ACCESS_KEY = "nexora-soc-2026"
