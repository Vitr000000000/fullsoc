import inspect
import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from html import escape
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Mini SOC",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# CONSTANTS
# ============================================================

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

MAX_RECORDS = 5000
FAILED_THRESHOLD = 3                    # alert when MORE than this
FAILED_WINDOW = timedelta(minutes=10)   # ... within this window, per IP

SSH_PROCESSES = ("sshd", "sshd-session", "sshd-auth")
ACCOUNT_PROCESSES = ("useradd",)

# Small local file that remembers when the user pressed CLEAR.
# The Debian system journal itself is never modified.
STATE_FILE = Path(__file__).with_name("mini_soc_state.json")

EVENT_COLUMNS = [
    "Time",
    "Event Type",
    "Username",
    "Source IP",
    "Status"
]

ALERT_COLUMNS = [
    "Alert ID",
    "Time",
    "Severity",
    "Source IP",
    "Description"
]

EVENT_LABELS = {
    1001: "Successful SSH Login",
    1002: "Failed SSH Login",
    1003: "User Account Created"
}

# Palette (kept in sync with the CSS variables below)
CYAN = "#22d3ee"
BLUE = "#3b82f6"
RED = "#ef4444"
ORANGE = "#f59e0b"
GREEN = "#22c55e"
TEXT = "#e6f0fa"
MUTED = "#8aa0b8"
GRID = "#1c2d45"
CARD = "#0f1a2b"

EVENT_COLORS = {
    1001: GREEN,
    1002: RED,
    1003: BLUE
}

SEVERITY_COLORS = {
    "High": RED,
    "Medium": ORANGE,
    "Low": CYAN
}

STATUS_COLORS = {
    "Success": "#4ade80",
    "Failed": "#f87171",
    "Created": "#60a5fa",
    "Detected": "#fbbf24",
    "Info": "#94a3b8"
}


# ============================================================
# COMPATIBILITY HELPERS (Streamlit versions)
# ============================================================

def stretch_kwargs(function):
    """
    Newer Streamlit versions use width="stretch",
    older ones use use_container_width=True.
    """

    parameters = inspect.signature(function).parameters

    if "width" in parameters:
        return {"width": "stretch"}

    return {"use_container_width": True}


BUTTON_STRETCH = stretch_kwargs(st.button)
CHART_STRETCH = stretch_kwargs(st.altair_chart)
BUTTON_HAS_ICON = "icon" in inspect.signature(st.button).parameters
HAS_DIALOG = hasattr(st, "dialog")


# ============================================================
# ICONS (inline SVG, no external dependency)
# ============================================================

ICON_PATHS = {
    "shield": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="M8 12h2l1.5-3 2 6 1.5-3h1"/>'
    ),
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "bell": (
        '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>'
        '<path d="M13.73 21a2 2 0 0 1-3.46 0"/>'
    ),
    "x-circle": (
        '<circle cx="12" cy="12" r="10"/>'
        '<line x1="15" y1="9" x2="9" y2="15"/>'
        '<line x1="9" y1="9" x2="15" y2="15"/>'
    ),
    "check-circle": (
        '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>'
        '<polyline points="22 4 12 14.01 9 11.01"/>'
    ),
    "user-plus": (
        '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>'
        '<circle cx="8.5" cy="7" r="4"/>'
        '<line x1="20" y1="8" x2="20" y2="14"/>'
        '<line x1="23" y1="11" x2="17" y2="11"/>'
    ),
    "shield-ok": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<polyline points="8.5 12 11 14.5 15.5 9.5"/>'
    ),
    "inbox": (
        '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>'
        '<path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>'
    ),
    "trash": (
        '<polyline points="3 6 5 6 21 6"/>'
        '<path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>'
        '<path d="M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>'
    )
}


def icon(name, size=20):
    return (
        f'<svg viewBox="0 0 24 24" width="{size}" height="{size}" '
        'fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round">'
        f'{ICON_PATHS[name]}</svg>'
    )


def html(markup):
    """
    Render HTML safely through Markdown: every line is stripped and
    joined so that indentation or blank lines never turn the HTML
    into a Markdown code block.
    """

    st.markdown(
        "".join(line.strip() for line in markup.splitlines()),
        unsafe_allow_html=True
    )


# ============================================================
# SOC THEME
# ============================================================

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');

    :root {
        --bg: #070c14;
        --bg2: #0a121e;
        --card: #0f1a2b;
        --card2: #132238;
        --border: #1c2d45;
        --cyan: #22d3ee;
        --blue: #3b82f6;
        --red: #ef4444;
        --orange: #f59e0b;
        --green: #22c55e;
        --text: #e6f0fa;
        --muted: #8aa0b8;
        --mono: 'IBM Plex Mono', 'Consolas', monospace;
    }

    html, body, .stApp, [class*="css"] {
        font-family: 'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif;
    }

    /* Background: deep navy with a faint network grid and a soft glow */
    .stApp {
        color: var(--text);
        background:
            radial-gradient(1100px 480px at 88% -8%, rgba(34,211,238,.10), transparent 60%),
            linear-gradient(rgba(34,211,238,.03) 1px, transparent 1px) 0 0 / 48px 48px,
            linear-gradient(90deg, rgba(34,211,238,.03) 1px, transparent 1px) 0 0 / 48px 48px,
            var(--bg);
    }

    header[data-testid="stHeader"] { background: transparent; }
    #MainMenu, footer { visibility: hidden; }

    .block-container {
        max-width: 1400px;
        padding-top: 1.6rem;
        padding-bottom: 3rem;
    }

    /* ---------- Sidebar ---------- */
    [data-testid="stSidebar"] {
        background: var(--bg2);
        border-right: 1px solid var(--border);
    }

    .side-brand {
        display: flex; align-items: center; gap: 12px;
        padding: 4px 0 2px;
    }
    .side-brand .logo {
        width: 38px; height: 38px; border-radius: 10px;
        display: grid; place-items: center; color: var(--cyan);
        background: rgba(34,211,238,.10);
        border: 1px solid rgba(34,211,238,.35);
    }
    .side-brand .name { font-weight: 600; font-size: 19px; line-height: 1.1; }
    .side-brand .sub { color: var(--muted); font-size: 12px; }

    .side-note {
        color: var(--muted); font-size: 13px; line-height: 1.5;
        border: 1px solid var(--border); border-radius: 10px;
        padding: 10px 12px; background: rgba(15,26,43,.6);
    }
    .side-note b { color: var(--text); font-weight: 500; }

    /* ---------- Buttons ---------- */
    .stButton > button {
        border-radius: 9px;
        border: 1px solid var(--border);
        background: var(--card);
        color: var(--text);
        font-weight: 500;
        transition: border-color .15s, color .15s, background .15s;
    }
    .stButton > button:hover {
        border-color: var(--cyan);
        color: var(--cyan);
        background: rgba(34,211,238,.06);
    }
    .stButton > button:focus-visible {
        outline: 2px solid var(--cyan);
        outline-offset: 2px;
    }
    .stButton > button[kind="primary"],
    .stButton > button[data-testid="stBaseButton-primary"] {
        background: linear-gradient(135deg, rgba(34,211,238,.20), rgba(59,130,246,.18));
        border-color: rgba(34,211,238,.55);
        color: var(--cyan);
    }
    [class*="st-key-clear_"] button:hover {
        border-color: var(--red);
        color: #fca5a5;
        background: rgba(239,68,68,.10);
    }
    .st-key-dlg_confirm button,
    .st-key-dlg_confirm button[data-testid="stBaseButton-primary"] {
        background: rgba(239,68,68,.18);
        border-color: rgba(239,68,68,.7);
        color: #fecaca;
    }
    .st-key-dlg_confirm button:hover {
        background: rgba(239,68,68,.30);
        border-color: var(--red);
        color: #fff;
    }

    /* ---------- Header ---------- */
    .soc-header { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 14px; }
    .brand-logo {
        width: 48px; height: 48px; border-radius: 12px;
        display: grid; place-items: center; color: var(--cyan);
        background: linear-gradient(135deg, rgba(34,211,238,.18), rgba(59,130,246,.12));
        border: 1px solid rgba(34,211,238,.4);
        box-shadow: 0 0 24px rgba(34,211,238,.16);
    }
    .brand-name { font-size: 27px; font-weight: 600; line-height: 1.1; letter-spacing: .2px; }
    .brand-sub { color: var(--muted); font-size: 13px; }
    .head-meta {
        display: flex; flex-direction: column; gap: 6px; align-items: flex-start;
        padding-left: 18px; border-left: 1px solid var(--border);
    }
    .meta-time { color: var(--muted); font-size: 13px; font-family: var(--mono); }

    .status-pill {
        display: inline-flex; align-items: center; gap: 8px;
        padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 500;
        border: 1px solid; 
    }
    .status-pill.ok { color: #4ade80; background: rgba(34,197,94,.10); border-color: rgba(34,197,94,.4); }
    .status-pill.down { color: #f87171; background: rgba(239,68,68,.10); border-color: rgba(239,68,68,.45); }
    .status-pill .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
    .status-pill.ok .dot { animation: pulse 2.4s ease-in-out infinite; }
    @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .35; } }
    @media (prefers-reduced-motion: reduce) { .status-pill.ok .dot { animation: none; } }

    .soc-rule {
        height: 1px; margin: 16px 0 22px;
        background: linear-gradient(90deg, var(--cyan), rgba(59,130,246,.35) 35%, transparent 85%);
        opacity: .55;
    }

    /* ---------- Stat cards ---------- */
    .stat-card {
        position: relative; overflow: hidden;
        background: linear-gradient(180deg, var(--card2), var(--card));
        border: 1px solid var(--border);
        border-radius: 12px; padding: 16px 18px 14px;
        min-height: 128px;
    }
    .stat-card::before {
        content: ""; position: absolute; left: 0; right: 0; top: 0; height: 2px;
        background: var(--accent);
        box-shadow: 0 0 14px var(--accent);
    }
    .stat-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
    .stat-label { color: var(--muted); font-size: 14px; font-weight: 500; }
    .stat-icon {
        width: 34px; height: 34px; border-radius: 9px; flex: none;
        display: grid; place-items: center; color: var(--accent);
        background: color-mix(in srgb, var(--accent) 14%, transparent);
        border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
    }
    .stat-value {
        font-size: 36px; font-weight: 600; line-height: 1.15; margin-top: 10px;
        font-variant-numeric: tabular-nums;
    }
    .stat-sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }

    /* ---------- Panels & section titles ---------- */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: rgba(15,26,43,.72);
        border-color: var(--border) !important;
        border-radius: 12px;
    }
    .sec-title { display: flex; align-items: baseline; gap: 12px; margin: 2px 0 8px; }
    .sec-title h3 {
        margin: 0; padding: 0 0 0 10px; font-size: 17px; font-weight: 600;
        border-left: 3px solid var(--cyan); line-height: 1.2;
    }
    .sec-title span { color: var(--muted); font-size: 13px; }

    .page-title h2 { margin: 0; font-size: 22px; font-weight: 600; }
    .page-title p { margin: 2px 0 0; color: var(--muted); font-size: 14px; }

    /* ---------- Alerts ---------- */
    .alert-item {
        border: 1px solid var(--border);
        border-left: 3px solid var(--sev);
        background: linear-gradient(90deg, color-mix(in srgb, var(--sev) 8%, transparent), transparent 55%);
        border-radius: 10px; padding: 10px 14px; margin-bottom: 10px;
    }
    .alert-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; }
    .sev-badge {
        color: var(--sev); font-weight: 600; font-size: 12.5px;
        padding: 2px 10px; border-radius: 999px;
        border: 1px solid color-mix(in srgb, var(--sev) 55%, transparent);
        background: color-mix(in srgb, var(--sev) 14%, transparent);
    }
    .alert-id { font-weight: 600; font-family: var(--mono); font-size: 13.5px; }
    .alert-meta { color: var(--muted); font-size: 13px; font-family: var(--mono); }
    .alert-desc { margin-top: 6px; font-size: 14px; color: #cbd8e6; line-height: 1.45; }

    /* ---------- Empty states ---------- */
    .empty {
        display: flex; align-items: center; gap: 14px;
        border: 1px dashed var(--border); border-radius: 10px;
        padding: 16px 18px; color: var(--muted); font-size: 14px;
    }
    .empty .e-icon { color: var(--tone); flex: none; }
    .empty b { color: var(--text); font-weight: 500; display: block; }

    /* ---------- Settings ---------- */
    .kv { display: flex; justify-content: space-between; gap: 18px; padding: 10px 0; border-bottom: 1px solid var(--border); font-size: 14px; }
    .kv:last-child { border-bottom: 0; }
    .kv .k { color: var(--muted); }
    .kv .v { text-align: right; }
    .chip {
        display: inline-block; margin-left: 6px; padding: 1px 9px; border-radius: 6px;
        font-family: var(--mono); font-size: 13px;
        color: var(--cyan); background: rgba(34,211,238,.08); border: 1px solid rgba(34,211,238,.28);
    }

    /* ---------- Streamlit widgets ---------- */
    [data-testid="stAlert"] { border-radius: 10px; }
    [data-testid="stDataFrame"] { border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }

    @media (max-width: 900px) {
        .head-meta { border-left: 0; padding-left: 0; }
        .stat-value { font-size: 30px; }
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# READ DEBIAN SECURITY EVENTS FROM THE SYSTEMD JOURNAL
# ============================================================

def read_linux_events():
    """
    Collect SSH authentication and account-creation events.

    journalctl filters BEFORE applying the record limit, and only
    accepts messages written by root-owned sshd / useradd processes,
    so ordinary users cannot forge events with "logger".
    """

    command = [
        "journalctl", "--no-pager", "--all", "-o", "json",
        "-n", str(MAX_RECORDS), "_UID=0"
    ]
    command += [f"_COMM={name}" for name in SSH_PROCESSES + ACCOUNT_PROCESSES]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        check=True,
        timeout=30
    )

    rows = []
    records = 0

    for line in result.stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        records += 1
        event = parse_record(record)

        if event:
            rows.append(event)

    events = pd.DataFrame(rows, columns=EVENT_COLUMNS)

    # Newest first
    events = events.sort_values(
        "Time", ascending=False, kind="stable"
    ).reset_index(drop=True)

    return events, records


def parse_record(record):
    """Turn one journal record into an event, or None."""

    message = record.get("MESSAGE")
    process = record.get("_COMM")

    # journalctl encodes non-printable messages as a list of bytes
    if isinstance(message, list):
        try:
            message = bytes(message).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return None

    if not isinstance(message, str):
        return None

    event = None

    if process in SSH_PROCESSES:
        # Anchored at both ends: a crafted username cannot spoof the IP
        match = re.match(
            r"(Accepted|Failed) \S+ for (?:invalid user )?(.*) "
            r"from (\S+) port \d+",
            message
        )
        if match:
            success = match.group(1) == "Accepted"
            event = (
                1001 if success else 1002,
                match.group(2),
                match.group(3),
                "Success" if success else "Failed"
            )

    elif process in ACCOUNT_PROCESSES:
        match = re.match(r"new user: name=([^,]+),", message)
        if match:
            event = (1003, match.group(1), "Local", "Created")

    if event is None:
        return None

    try:
        event_time = datetime.fromtimestamp(
            int(record["__REALTIME_TIMESTAMP"]) / 1_000_000
        )
    except (KeyError, TypeError, ValueError, OSError):
        return None

    return dict(zip(
        EVENT_COLUMNS,
        (event_time.strftime(TIME_FORMAT),) + event
    ))


def has_journal_access():
    """True if this user can read the full system journal."""

    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return True

    import grp

    allowed = {"adm", "systemd-journal", "wheel"}

    for group_id in os.getgroups() + [os.getegid()]:
        try:
            if grp.getgrgid(group_id).gr_name in allowed:
                return True
        except KeyError:
            continue

    return False


# ============================================================
# EXTERNAL RULES (JSON files, no code changes needed)
# ============================================================
#
# Rules are read from every *.json file in:
#   /etc/mini-soc/rules.d/   (your rules; wins over bundled ones)
#   <app folder>/rules/      (bundled rules)
# They are reloaded on every Refresh.

RULE_DIRS = [
    Path(os.environ.get("MINI_SOC_RULES", "/etc/mini-soc/rules.d")),
    Path(__file__).parent / "rules"
]

RULE_RECORDS = 20000
SEVERITIES = ("High", "Medium", "Low")


def compile_rule(raw, source):
    """Validate one rule dictionary and compile its regex."""

    rule_id = raw["id"]

    if not isinstance(rule_id, int) or rule_id < 2000:
        raise ValueError("id must be an integer >= 2000")

    severity = raw.get("severity", "Low")

    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")

    threshold = raw.get("threshold")

    if threshold:
        threshold = {
            "count": int(threshold["count"]),
            "window_minutes": int(threshold.get("window_minutes", 10)),
            "group_by": threshold.get("group_by", "ip")
        }

        if threshold["group_by"] not in ("ip", "user", "all"):
            raise ValueError("threshold.group_by must be ip, user or all")

    return {
        "id": rule_id,
        "name": str(raw["name"]),
        "severity": severity,
        "alert": raw.get("alert", True) is not False,
        "status": str(raw.get("status", "Detected")),
        "description": str(raw.get("description", "")),
        "process": [str(p) for p in raw.get("process", [])],
        "regex": re.compile(raw["regex"]),
        "threshold": threshold,
        "source": source
    }


def load_rules():
    """Return (rules, problems). A broken file never stops the app."""

    rules, problems, seen = [], [], set()

    for folder in RULE_DIRS:

        if not folder.is_dir():
            continue

        for path in sorted(folder.glob("*.json")):

            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception as error:
                problems.append(f"{path.name}: {error}")
                continue

            items = data.get("rules", []) if isinstance(data, dict) else data

            for raw in items:

                try:

                    if raw.get("enabled", True) is False:
                        continue

                    rule = compile_rule(raw, path.name)

                except Exception as error:
                    label = raw.get("id", "?") if isinstance(raw, dict) else "?"
                    problems.append(f"{path.name} rule {label}: {error}")
                    continue

                if rule["id"] in seen:
                    problems.append(
                        f"{path.name}: rule {rule['id']} ignored "
                        "(duplicate id)"
                    )
                    continue

                seen.add(rule["id"])
                rules.append(rule)

    return rules, problems


def read_rule_records():
    """Read the recent journal once, keeping only the needed fields."""

    result = subprocess.run(
        [
            "journalctl", "--no-pager", "--all", "-o", "json",
            "--output-fields=MESSAGE,_COMM,_UID,_TRANSPORT,SYSLOG_IDENTIFIER",
            "-n", str(RULE_RECORDS)
        ],
        capture_output=True,
        text=True,
        errors="replace",
        check=True,
        timeout=60
    )

    records = []

    for line in result.stdout.splitlines():

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        message = record.get("MESSAGE")

        if isinstance(message, list):
            try:
                message = bytes(message).decode("utf-8", errors="replace")
            except (TypeError, ValueError):
                continue

        if not isinstance(message, str):
            continue

        # Only root-owned processes and the kernel are trusted, so a
        # normal user cannot forge entries with "logger".
        if record.get("_UID") != "0" and record.get("_TRANSPORT") != "kernel":
            continue

        try:
            moment = datetime.fromtimestamp(
                int(record["__REALTIME_TIMESTAMP"]) / 1_000_000
            )
        except (KeyError, TypeError, ValueError, OSError):
            continue

        records.append({
            "time": moment,
            "process": record.get("_COMM") or record.get("SYSLOG_IDENTIFIER", ""),
            "message": message
        })

    return records


def apply_rules(records, rules):
    """Match journal records against the loaded rules."""

    alerts = []
    events = []

    for rule in rules:

        hits = []

        for record in records:

            if rule["process"] and record["process"] not in rule["process"]:
                continue

            match = rule["regex"].search(record["message"])

            if not match:
                continue

            fields = match.groupdict()
            hits.append((
                record["time"],
                fields.get("ip") or "-",
                fields.get("user") or "-"
            ))

        if not hits:
            continue

        # Every match is a security event, like SSH logins (1001-1003)
        for moment, ip, user in sorted(hits, reverse=True)[:500]:
            events.append({
                "Time": moment.strftime(TIME_FORMAT),
                "Event Type": rule["id"],
                "Username": user if user != "-" else "Unknown",
                "Source IP": ip if ip != "-" else "Unknown",
                "Status": rule["status"]
            })

        # Event-only rules never raise alerts
        if not rule["alert"]:
            continue

        threshold = rule["threshold"]

        if threshold:

            window = timedelta(minutes=threshold["window_minutes"])
            groups = {}

            for moment, ip, user in hits:
                key = {"ip": ip, "user": user}.get(threshold["group_by"], "all")
                groups.setdefault(key, []).append((moment, ip, user))

            hits = []

            for key, group in groups.items():

                group.sort()
                start = 0
                last_alert = None

                for end, (moment, ip, user) in enumerate(group):

                    while moment - group[start][0] > window:
                        start += 1

                    count = end - start + 1

                    # One alert per burst: skip hits inside the last window
                    if count > threshold["count"] and (
                        last_alert is None or moment - last_alert > window
                    ):
                        last_alert = moment
                        hits.append((moment, ip, user, count))

        for hit in sorted(hits, reverse=True)[:200]:

            moment, ip, user = hit[:3]
            details = [rule["description"] or rule["name"]]

            if user != "-":
                details.append(f"User: {user}.")

            if len(hit) == 4:
                details.append(
                    f"{hit[3]} events within "
                    f"{threshold['window_minutes']} minutes."
                )

            alerts.append({
                "Alert ID": rule["id"],
                "Time": moment.strftime(TIME_FORMAT),
                "Severity": rule["severity"],
                "Source IP": ip,
                "Description": f"{rule['name']}. " + " ".join(details)
            })

    return (
        pd.DataFrame(alerts, columns=ALERT_COLUMNS),
        pd.DataFrame(events, columns=EVENT_COLUMNS)
    )


# ============================================================
# DETECTION RULE
# ============================================================

def detect_alerts(events_df):
    """
    Alert Rule 1001: more than three failed SSH logins from one
    source IP within 10 minutes.
    Alert Rule 1002: a Debian user account creation event.
    """

    alerts = []

    if events_df.empty:
        return pd.DataFrame(
            columns=ALERT_COLUMNS
        )

    # Get only failed login events
    failed_logins = events_df[
        events_df["Event Type"] == 1002
    ]

    # --------------------------------------------------------
    # ALERT 1001 (one alert per source IP and burst)
    # --------------------------------------------------------

    for source_ip, group in failed_logins.groupby("Source IP"):

        times = sorted(pd.to_datetime(group["Time"], format=TIME_FORMAT))
        bursts = []

        for current in times:
            # A burst stays open while attempts are close together
            if bursts and current - bursts[-1][-1] <= FAILED_WINDOW:
                bursts[-1].append(current)
            else:
                bursts.append([current])

        for burst in bursts:

            # Largest number of attempts inside any 10-minute window
            start = peak = 0

            for end, current in enumerate(burst):
                while current - burst[start] > FAILED_WINDOW:
                    start += 1
                peak = max(peak, end - start + 1)

            if peak <= FAILED_THRESHOLD:
                continue

            alerts.append(
                {
                    "Alert ID": 1001,
                    "Time": burst[-1].strftime(TIME_FORMAT),
                    "Severity": "High",
                    "Source IP": source_ip,
                    "Description": (
                        "More than 3 failed SSH logins within 10 minutes. "
                        f"Attempts in this burst: {len(burst)}"
                    )
                }
            )

    # --------------------------------------------------------
    # ALERT 1002 - NEW DEBIAN USER ACCOUNT CREATED
    # --------------------------------------------------------

    account_events = events_df[
        events_df["Event Type"] == 1003
    ]

    # Avoid duplicate alerts for the same event in one refresh
    account_events = account_events.drop_duplicates(
        subset=["Time", "Username"]
    )

    for _, account_event in account_events.iterrows():

        new_username = account_event["Username"]

        if new_username in ("Unknown", "-", ""):
            account_text = "New Debian user account created."
        else:
            account_text = (
                "New Debian user account created: "
                f"{new_username}."
            )

        alerts.append(
            {
                "Alert ID": 1002,
                "Time": account_event["Time"],
                "Severity": "Medium",
                "Source IP": account_event["Source IP"],
                "Description": (
                    f"{account_text} "
                    "Verify whether this account creation "
                    "was authorized."
                )
            }
        )

    return pd.DataFrame(
        alerts,
        columns=ALERT_COLUMNS
    )



# ============================================================
# CLEAR STATE (persistent "clear point")
# ============================================================
#
# The application reads the system journal. CLEAR records a time
# marker; it does not delete or modify system logs.
# The marker is stored in a small JSON file so it survives a
# restart of the application.

def load_state():

    try:

        return json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )

    except Exception:

        return {}


def save_state(state):

    try:

        STATE_FILE.write_text(
            json.dumps(state, indent=2),
            encoding="utf-8"
        )

        return True

    except Exception:

        return False


def perform_clear():
    """
    Hide all existing events and alerts and reset statistics.
    """

    cleared_at = datetime.now().strftime(TIME_FORMAT)

    state = load_state()
    state["cleared_at"] = cleared_at
    state["clear_count"] = int(state.get("clear_count", 0)) + 1

    saved = save_state(state)

    st.session_state.cleared_at = cleared_at
    st.session_state.flash = (
        f"Data cleared at {cleared_at}. Events, alerts and "
        "statistics have been reset."
        + (
            ""
            if saved
            else " The clear point could not be saved to disk and "
                 "will be lost when the application restarts."
        )
    )


def apply_clear_point(df):
    """
    Keep only events generated after the last CLEAR.
    """

    cleared_at = st.session_state.get("cleared_at")

    if not cleared_at or df.empty:
        return df

    # "%Y-%m-%d %H:%M:%S" strings sort chronologically
    return df[df["Time"] > cleared_at].reset_index(drop=True)


def clear_form():
    """
    Confirmation content (shown in a dialog, or inline on
    Streamlit versions without st.dialog).
    """

    html(
        f"""
        <div class="alert-item" style="--sev:{RED}">
            <div class="alert-top"><span class="sev-badge">Warning</span></div>
            <div class="alert-desc">
                This operation will hide the security events and alerts
                currently shown in Mini SOC and reset every statistic,
                chart and table. Only events generated after this moment
                will be displayed.
            </div>
        </div>
        """
    )

    st.caption(
        "Your Debian system logs are not modified. Mini SOC only "
        "records a clear point and ignores older events."
    )

    left, right = st.columns(2)

    with left:

        if st.button(
            "Cancel",
            key="dlg_cancel",
            **BUTTON_STRETCH
        ):

            st.session_state.confirm_clear = False
            st.rerun()

    with right:

        if st.button(
            "Confirm Clear",
            key="dlg_confirm",
            type="primary",
            **BUTTON_STRETCH
        ):

            perform_clear()
            st.session_state.confirm_clear = False
            st.rerun()


if HAS_DIALOG:

    @st.dialog("Clear all data?")
    def clear_dialog():
        clear_form()


def clear_button(key):

    kwargs = {"icon": ":material/delete:"} if BUTTON_HAS_ICON else {}

    if st.button(
        "Clear",
        key=key,
        help="Hide current events and alerts (system logs are kept)",
        **BUTTON_STRETCH,
        **kwargs
    ):

        if HAS_DIALOG:
            clear_dialog()
        else:
            st.session_state.confirm_clear = True
            st.rerun()


# ============================================================
# NAVIGATION
# ============================================================

PAGES = [
    "Dashboard",
    "Security Events",
    "Alerts",
    "Settings"
]

PAGE_ICONS = {
    "Dashboard": ":material/dashboard:",
    "Security Events": ":material/receipt_long:",
    "Alerts": ":material/notifications_active:",
    "Settings": ":material/settings:"
}


if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

if "cleared_at" not in st.session_state:
    st.session_state.cleared_at = load_state().get("cleared_at")

if "confirm_clear" not in st.session_state:
    st.session_state.confirm_clear = False


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    html(
        f"""
        <div class="side-brand">
            <div class="logo">{icon("shield", 22)}</div>
            <div>
                <div class="name">Mini SOC</div>
                <div class="sub">Security Operations Center</div>
            </div>
        </div>
        """
    )

    st.divider()

    for name in PAGES:

        nav_kwargs = (
            {"icon": PAGE_ICONS[name]} if BUTTON_HAS_ICON else {}
        )

        if st.button(
            name,
            key=f"nav_{name}",
            type=(
                "primary"
                if st.session_state.page == name
                else "secondary"
            ),
            **BUTTON_STRETCH,
            **nav_kwargs
        ):

            st.session_state.page = name
            st.rerun()

    st.divider()

    html(
        """
        <div class="side-note">
            <b>Data source</b><br>Debian systemd journal<br>
            SSH authentication and user creation
        </div>
        """
    )


# ============================================================
# READ DEBIAN JOURNAL EVENTS
# ============================================================

try:

    raw_events_df, record_count = read_linux_events()

    error_message = None

except Exception as error:

    raw_events_df = pd.DataFrame(
        columns=EVENT_COLUMNS
    )

    record_count = 0

    error_message = str(error)

    stderr = getattr(error, "stderr", None)

    if stderr:
        error_message += f"\n{stderr}"


journal_access = has_journal_access()


rules, rule_problems = load_rules()

try:

    custom_alerts_raw, custom_events_raw = apply_rules(
        read_rule_records(), rules
    )

except Exception as error:

    custom_alerts_raw = pd.DataFrame(columns=ALERT_COLUMNS)
    custom_events_raw = pd.DataFrame(columns=EVENT_COLUMNS)
    rule_problems.append(f"Journal read for custom rules failed: {error}")

# Give every rule an event type with its own label and color
PALETTE = ["#a78bfa", "#f472b6", "#2dd4bf", "#fb923c", "#facc15",
           "#38bdf8", "#c084fc", "#34d399", "#f87171", "#94a3b8"]

for index, rule in enumerate(rules):
    EVENT_LABELS[rule["id"]] = rule["name"]
    EVENT_COLORS[rule["id"]] = PALETTE[index % len(PALETTE)]

if not custom_events_raw.empty:

    raw_events_df = pd.concat(
        [raw_events_df, custom_events_raw], ignore_index=True
    ).sort_values("Time", ascending=False, kind="stable").reset_index(drop=True)

# Events recorded before the last CLEAR are hidden
events_df = apply_clear_point(raw_events_df)

hidden_count = len(raw_events_df) - len(events_df)

# Events are re-read on every run, so this is the real refresh time
last_refresh = datetime.now().strftime(TIME_FORMAT)


# ============================================================
# GENERATE ALERTS
# ============================================================

custom_alerts_df = apply_clear_point(custom_alerts_raw)

alerts_df = pd.concat(
    [detect_alerts(events_df), custom_alerts_df],
    ignore_index=True
)


# ============================================================
# UI COMPONENTS
# ============================================================

def section_title(title, subtitle=""):

    sub = f"<span>{escape(subtitle)}</span>" if subtitle else ""

    html(
        f'<div class="sec-title"><h3>{escape(title)}</h3>{sub}</div>'
    )


def stat_card(label, value, sub, icon_name, accent):
    """
    Render a statistic card. Values are escaped before insertion.
    """

    html(
        f"""
        <div class="stat-card" style="--accent:{accent}">
            <div class="stat-top">
                <span class="stat-label">{escape(str(label))}</span>
                <span class="stat-icon">{icon(icon_name, 18)}</span>
            </div>
            <div class="stat-value">{escape(str(value))}</div>
            <div class="stat-sub">{escape(str(sub))}</div>
        </div>
        """
    )


def empty_state(title, text, tone=GREEN, icon_name="shield-ok"):

    html(
        f"""
        <div class="empty" style="--tone:{tone}">
            <span class="e-icon">{icon(icon_name, 28)}</span>
            <div><b>{escape(title)}</b>{escape(text)}</div>
        </div>
        """
    )


def page_title(title, subtitle, clear_key=None):

    left, right = st.columns([6, 1])

    with left:

        html(
            f"""
            <div class="page-title">
                <h2>{escape(title)}</h2>
                <p>{escape(subtitle)}</p>
            </div>
            """
        )

    with right:

        if clear_key:
            clear_button(clear_key)


def alert_cards(df, limit=None):

    if df.empty:

        empty_state(
            "No security alerts detected",
            "Detection rules are active and nothing suspicious "
            "has been found."
        )

        return

    data = df.sort_values(
        "Time",
        ascending=False
    )

    if limit:
        data = data.head(limit)

    cards = []

    for _, alert in data.iterrows():

        severity = str(alert["Severity"])
        color = SEVERITY_COLORS.get(severity, CYAN)

        cards.append(
            f'<div class="alert-item" style="--sev:{color}">'
            '<div class="alert-top">'
            f'<span class="sev-badge">{escape(severity)}</span>'
            f'<span class="alert-id">Alert #{escape(str(alert["Alert ID"]))}</span>'
            f'<span class="alert-meta">{escape(str(alert["Time"]))}</span>'
            f'<span class="alert-meta">Source IP {escape(str(alert["Source IP"]))}</span>'
            '</div>'
            f'<div class="alert-desc">{escape(str(alert["Description"]))}</div>'
            '</div>'
        )

    html("".join(cards))


def color_cells(value):

    color = STATUS_COLORS.get(value) or {
        "High": RED,
        "Medium": ORANGE,
        "Low": CYAN
    }.get(value)

    if color:
        return f"color: {color}; font-weight: 600"

    return ""


def show_table(data):
    """
    Dark, color-coded table (Status / Severity are highlighted).
    """

    if data.empty:

        empty_state(
            "No data to display",
            "New events will appear here after the next refresh.",
            tone=CYAN,
            icon_name="inbox"
        )

        return

    column_config = {}

    if "Event Type" in data.columns:
        column_config["Event Type"] = st.column_config.NumberColumn(
            "Event Type",
            format="%d"
        )

    if "Alert ID" in data.columns:
        column_config["Alert ID"] = st.column_config.NumberColumn(
            "Alert ID",
            format="%d"
        )

    if "Event Type" in data.columns:
        data = data.copy()
        data.insert(1, "Event", data["Event Type"].map(EVENT_LABELS))

    styled = data

    try:

        styler = data.style
        apply_map = getattr(styler, "map", None) or styler.applymap

        styled = apply_map(
            color_cells,
            subset=[
                column
                for column in ("Status", "Severity")
                if column in data.columns
            ]
        )

    except Exception:

        styled = data

    try:

        st.dataframe(
            styled,
            width="stretch",
            hide_index=True,
            column_config=column_config
        )

    except Exception:

        st.dataframe(
            styled,
            use_container_width=True,
            hide_index=True,
            column_config=column_config
        )


# ============================================================
# CHARTS
# ============================================================

def finish_chart(chart, height):
    """
    Apply the SOC theme to an Altair chart.
    """

    return (
        chart
        .properties(height=height, background="transparent")
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor=MUTED,
            titleColor=MUTED,
            gridColor=GRID,
            domainColor=GRID,
            tickColor=GRID,
            labelFont="IBM Plex Sans",
            gridOpacity=0.7
        )
        .configure_legend(
            labelColor=MUTED,
            titleColor=MUTED,
            orient="bottom",
            labelFontSize=12,
            symbolType="circle"
        )
    )


def draw_chart(chart, height):

    st.altair_chart(
        finish_chart(chart, height),
        theme=None,
        **CHART_STRETCH
    )


def events_by_id_chart(df):

    counts = df["Event Type"].value_counts()

    # Built-in types always shown; rule types only when they occurred
    ids = [i for i in EVENT_LABELS if i < 2000 or i in counts.index]

    counts = counts.reindex(ids, fill_value=0)

    data = pd.DataFrame(
        {
            "event_id": [str(i) for i in ids],
            "event": [EVENT_LABELS[i] for i in ids],
            "count": counts.values
        }
    )

    scale = alt.Scale(
        domain=[EVENT_LABELS[i] for i in ids],
        range=[EVENT_COLORS[i] for i in ids]
    )

    base = alt.Chart(data).encode(
        x=alt.X(
            "event_id:N",
            title=None,
            axis=alt.Axis(labelAngle=0)
        ),
        y=alt.Y(
            "count:Q",
            title=None,
            axis=alt.Axis(tickMinStep=1)
        )
    )

    bars = base.mark_bar(
        cornerRadiusTopLeft=4,
        cornerRadiusTopRight=4,
        size=46
    ).encode(
        color=alt.Color(
            "event:N",
            scale=scale,
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("event_id:N", title="Event Type"),
            alt.Tooltip("event:N", title="Type"),
            alt.Tooltip("count:Q", title="Events")
        ]
    )

    labels = base.mark_text(
        dy=-8,
        color=TEXT,
        fontWeight=600
    ).encode(text="count:Q")

    return bars + labels


def timeline_chart(df):

    data = df.copy()

    data["dt"] = pd.to_datetime(
        data["Time"],
        errors="coerce"
    )

    data = data.dropna(subset=["dt"])

    if data.empty:
        return None

    start = data["dt"].min()
    end = data["dt"].max()
    span = end - start

    # Pick a bucket size that gives a readable curve
    if span <= pd.Timedelta(hours=6):
        freq, label_format = "5min", "%H:%M"
    elif span <= pd.Timedelta(days=2):
        freq, label_format = "60min", "%d %b %H:%M"
    else:
        freq, label_format = "1D", "%d %b"

    data["bucket"] = data["dt"].dt.floor(freq)

    grid = (
        data
        .groupby(["bucket", "Event Type"])
        .size()
        .unstack(fill_value=0)
    )

    full_range = pd.date_range(
        start.floor(freq),
        end.floor(freq),
        freq=freq
    )

    grid = grid.reindex(
        full_range,
        fill_value=0
    )

    grid.index.name = "bucket"

    long = (
        grid
        .reset_index()
        .melt(
            id_vars="bucket",
            var_name="event_id",
            value_name="count"
        )
    )

    long["event"] = long["event_id"].map(EVENT_LABELS)

    scale = alt.Scale(
        domain=[EVENT_LABELS[i] for i in EVENT_LABELS],
        range=[EVENT_COLORS[i] for i in EVENT_LABELS]
    )

    return alt.Chart(long).mark_line(
        point=alt.OverlayMarkDef(size=45, filled=True),
        strokeWidth=2.2,
        interpolate="monotone"
    ).encode(
        x=alt.X(
            "bucket:T",
            title=None,
            axis=alt.Axis(format=label_format, labelAngle=0)
        ),
        y=alt.Y(
            "count:Q",
            title=None,
            axis=alt.Axis(tickMinStep=1)
        ),
        color=alt.Color(
            "event:N",
            scale=scale,
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("bucket:T", title="Time", format="%Y-%m-%d %H:%M"),
            alt.Tooltip("event:N", title="Type"),
            alt.Tooltip("count:Q", title="Events")
        ]
    )


def severity_chart(df):

    order = ["High", "Medium", "Low"]

    counts = (
        df["Severity"]
        .value_counts()
        .reindex(order, fill_value=0)
    )

    data = pd.DataFrame(
        {
            "severity": order,
            "count": counts.values
        }
    )

    data = data[data["count"] > 0]

    return alt.Chart(data).mark_arc(
        innerRadius=58,
        outerRadius=96,
        stroke=CARD,
        strokeWidth=3
    ).encode(
        theta=alt.Theta("count:Q"),
        color=alt.Color(
            "severity:N",
            scale=alt.Scale(
                domain=order,
                range=[SEVERITY_COLORS[s] for s in order]
            ),
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("severity:N", title="Severity"),
            alt.Tooltip("count:Q", title="Alerts")
        ]
    )


# ============================================================
# HEADER
# ============================================================

if error_message:

    status_html = (
        '<span class="status-pill down"><i class="dot"></i>'
        'Monitoring interrupted</span>'
    )

elif not journal_access:

    status_html = (
        '<span class="status-pill down"><i class="dot"></i>'
        'Limited journal access</span>'
    )

else:

    status_html = (
        '<span class="status-pill ok"><i class="dot"></i>'
        'Monitoring active</span>'
    )


try:

    head_columns = st.columns(
        [6, 1, 1],
        vertical_alignment="center"
    )

except TypeError:

    head_columns = st.columns([6, 1, 1])


with head_columns[0]:

    html(
        f"""
        <div class="soc-header">
            <div class="brand">
                <div class="brand-logo">{icon("shield", 26)}</div>
                <div>
                    <div class="brand-name">Mini SOC</div>
                    <div class="brand-sub">Debian Security Monitoring</div>
                </div>
            </div>
            <div class="head-meta">
                {status_html}
                <span class="meta-time">Last refresh {escape(last_refresh)}</span>
            </div>
        </div>
        """
    )


with head_columns[1]:

    refresh_kwargs = (
        {"icon": ":material/refresh:"} if BUTTON_HAS_ICON else {}
    )

    # Any click reruns the script, which re-reads the system journal
    st.button(
        "Refresh",
        key="refresh",
        type="primary",
        **BUTTON_STRETCH,
        **refresh_kwargs
    )


with head_columns[2]:

    if st.session_state.page == "Dashboard":
        clear_button("clear_dash")


html('<div class="soc-rule"></div>')


# ============================================================
# MESSAGES
# ============================================================

flash = st.session_state.pop("flash", None)

if flash:
    st.success(flash, icon="✅")

# Inline confirmation for Streamlit versions without st.dialog
if st.session_state.confirm_clear and not HAS_DIALOG:

    with st.container(border=True):
        clear_form()

if error_message:

    st.error(
        "Could not read Debian system logs. Check journalctl access and press Refresh."
    )

    with st.expander(
        "Technical details"
    ):

        st.code(
            error_message
        )


# ============================================================
# DIAGNOSTICS: explain why the dashboard may be empty
# ============================================================

if not error_message:

    if not journal_access:

        st.warning(
            "This user cannot read the full system journal, so events "
            "are missing. Run the command below, then log out, log in "
            "again and restart Streamlit."
        )
        st.code("sudo usermod -aG systemd-journal $USER", language="bash")

    if events_df.empty and hidden_count:

        st.info(
            f"All {hidden_count:,} event(s) are hidden by the clear "
            f"point set at {st.session_state.cleared_at}."
        )

        if st.button("Show hidden events", key="restore"):

            state = load_state()
            state.pop("cleared_at", None)

            if not save_state(state):
                st.session_state.flash = (
                    "The clear point could not be removed from disk."
                )

            st.session_state.cleared_at = None
            st.rerun()

    elif events_df.empty and journal_access:

        if record_count:
            st.info(
                f"{record_count:,} sshd/useradd record(s) were read, but "
                "none is a login or account-creation event."
            )
        else:
            st.info(
                "The journal has no sshd or useradd records. Check that "
                "the SSH server is installed and running, then try a login."
            )
            st.code(
                "sudo apt install openssh-server\n"
                "sudo systemctl enable --now ssh\n"
                "ssh wronguser@localhost",
                language="bash"
            )


# ============================================================
# CURRENT PAGE
# ============================================================

page = st.session_state.page


# ============================================================
# DASHBOARD
# ============================================================

if page == "Dashboard":

    total = len(events_df)

    failed = int((events_df["Event Type"] == 1002).sum())
    success = int((events_df["Event Type"] == 1001).sum())
    created = int((events_df["Event Type"] == 1003).sum())
    alert_count = len(alerts_df)

    def value(number):
        return "--" if error_message else f"{number:,}"

    # --------------------------------------------------------
    # STATISTICS
    # --------------------------------------------------------

    columns = st.columns(5)

    cards = [
        ("Total Security Events", total, "Debian journal events", "activity", CYAN),
        ("Total Security Alerts", alert_count, "Built-in and custom rules", "bell", ORANGE),
        ("Failed Login Attempts", failed, "Failed SSH authentication", "x-circle", RED),
        ("Successful Logins", success, "Successful SSH authentication", "check-circle", GREEN),
        ("New User Accounts", created, "Debian user creation", "user-plus", BLUE)
    ]

    for column, (label, number, sub, icon_name, accent) in zip(columns, cards):

        with column:
            stat_card(label, value(number), sub, icon_name, accent)

    if hidden_count and not error_message:

        st.caption(
            f"{hidden_count:,} older event(s) hidden since the last "
            f"clear ({st.session_state.cleared_at})."
        )

    st.write("")

    # --------------------------------------------------------
    # CHARTS: TIMELINE + EVENTS BY ID
    # --------------------------------------------------------

    left, right = st.columns([3, 2])

    with left:

        with st.container(border=True):

            section_title(
                "Security events over time",
                "Events per time bucket"
            )

            timeline = (
                timeline_chart(events_df)
                if not events_df.empty
                else None
            )

            if timeline is None:

                empty_state(
                    "No events to plot",
                    "The timeline appears once matching events are loaded.",
                    tone=CYAN,
                    icon_name="inbox"
                )

            else:

                draw_chart(timeline, 300)

    with right:

        with st.container(border=True):

            section_title(
                "Events by Type",
                "Built-in and rule-based event types"
            )

            if events_df.empty:

                empty_state(
                    "No events to plot",
                    "Counts appear once matching events are loaded.",
                    tone=CYAN,
                    icon_name="inbox"
                )

            else:

                draw_chart(events_by_id_chart(events_df), 300)

    st.write("")

    # --------------------------------------------------------
    # RECENT ALERTS + SEVERITY
    # --------------------------------------------------------

    left, right = st.columns([3, 2])

    with left:

        with st.container(border=True):

            section_title(
                "Recent Security Alerts",
                f"{alert_count} detected"
            )

            alert_cards(alerts_df, limit=5)

    with right:

        with st.container(border=True):

            section_title(
                "Alerts by severity",
                f"{alert_count} total"
            )

            if alerts_df.empty:

                empty_state(
                    "Nothing to classify",
                    "Severity levels appear when an alert is raised."
                )

            else:

                draw_chart(severity_chart(alerts_df), 250)

    st.write("")

    # --------------------------------------------------------
    # RECENT SECURITY EVENTS
    # --------------------------------------------------------

    with st.container(border=True):

        section_title(
            "Recent Security Events",
            "10 most recent"
        )

        show_table(
            events_df.head(10)
        )


# ============================================================
# SECURITY EVENTS PAGE
# ============================================================

elif page == "Security Events":

    page_title(
        "Debian Security Events",
        "SSH, account and rule-based security events.",
        clear_key="clear_events"
    )

    st.write("")

    status_options = sorted(
        {"Success", "Failed", "Created"} | set(events_df["Status"])
    )

    f1, f2 = st.columns(2)

    with f1:

        selected_ids = st.multiselect(
            "Event Type",
            options=list(EVENT_LABELS),
            default=list(EVENT_LABELS),
            format_func=lambda i: f"{i} - {EVENT_LABELS[i]}"
        )

    with f2:

        selected_status = st.multiselect(
            "Status",
            options=status_options,
            default=status_options
        )

    filtered = events_df[
        events_df["Event Type"].isin(selected_ids)
        & events_df["Status"].isin(selected_status)
    ]

    st.caption(
        f"Showing {len(filtered):,} of {len(events_df):,} events."
    )

    show_table(filtered)


# ============================================================
# ALERTS PAGE
# ============================================================

elif page == "Alerts":

    page_title(
        "Security Alerts",
        "Alerts raised by the detection rules.",
        clear_key="clear_alerts"
    )

    st.write("")

    if alerts_df.empty:

        alert_cards(alerts_df)

    else:

        st.warning(
            f"{len(alerts_df)} "
            f"security alert(s) detected."
        )

        alert_cards(alerts_df)

        with st.expander("Table view"):
            show_table(alerts_df)


# ============================================================
# SETTINGS PAGE
# ============================================================

elif page == "Settings":

    page_title(
        "Settings",
        "Monitoring scope and detection rules."
    )

    st.write("")

    left, right = st.columns(2)

    with left:

        with st.container(border=True):

            section_title("Monitoring")

            html(
                """
                <div class="kv"><span class="k">Data source</span>
                    <span class="v">Debian systemd journal</span></div>
                <div class="kv"><span class="k">Events monitored</span>
                    <span class="v">SSH success, SSH failure, user creation, plus every custom rule</span></div>
                <div class="kv"><span class="k">Maximum sshd/useradd records per refresh</span>
                    <span class="v">5000</span></div>
                """
            )

            st.caption(
                "The dashboard reads existing Debian journal entries and does not generate activity."
            )

    with right:

        with st.container(border=True):

            section_title("Detection rules")

            html(
                f"""
                <div class="alert-item" style="--sev:{RED}">
                    <div class="alert-top">
                        <span class="sev-badge">High</span>
                        <span class="alert-id">Rule 1001</span>
                    </div>
                    <div class="alert-desc">More than 3 failed SSH logins from one IP within 10 minutes</div>
                </div>
                <div class="alert-item" style="--sev:{ORANGE}">
                    <div class="alert-top">
                        <span class="sev-badge">Medium</span>
                        <span class="alert-id">Rule 1002</span>
                    </div>
                    <div class="alert-desc">Debian user account created</div>
                </div>
                """
            )

    st.write("")

    with st.container(border=True):

        section_title("Custom rules", f"{len(rules)} loaded")

        for problem in rule_problems:
            st.warning(problem)

        if rules:
            show_table(pd.DataFrame([
                {
                    "Alert ID": r["id"],
                    "Severity": r["severity"],
                    "Rule": r["name"],
                    "Threshold": (
                        f"> {r['threshold']['count']} in "
                        f"{r['threshold']['window_minutes']} min"
                        if r["threshold"] else "each match"
                    ),
                    "File": r["source"]
                }
                for r in rules
            ]))
        else:
            st.caption(
                "No rule files found. Add *.json files to "
                "/etc/mini-soc/rules.d/ and press Refresh."
            )

    st.write("")

    with st.container(border=True):

        section_title("Stored data")

        cleared_at = st.session_state.cleared_at or "Never"

        html(
            f"""
            <div class="kv"><span class="k">Last clear</span>
                <span class="v">{escape(str(cleared_at))}</span></div>
            <div class="kv"><span class="k">Events hidden by the last clear</span>
                <span class="v">{hidden_count:,}</span></div>
            """
        )

        st.caption(
            "CLEAR never modifies the Debian system journal. It hides older events in Mini SOC only."
        )
