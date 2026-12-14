"""All constants and magic strings used across Nullbyte."""

from __future__ import annotations

# Severity levels (ordered low → high)
SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

SEVERITY_COLORS = {
    "LOW": "green",
    "MEDIUM": "yellow",
    "HIGH": "orange1",
    "CRITICAL": "red",
}

SEVERITY_ORDER = {level: idx for idx, level in enumerate(SEVERITY_LEVELS)}

# Log format identifiers
LOG_FORMAT_APACHE = "apache_access"
LOG_FORMAT_SSH = "ssh_auth"
LOG_FORMAT_SYSLOG = "syslog"
LOG_FORMAT_WINDOWS = "windows_event"

# Detection rule names
RULE_BRUTE_FORCE = "brute_force_ssh"
RULE_BRUTE_FORCE_WINDOWS = "brute_force_windows"
RULE_PORT_SCAN = "port_scan"
RULE_SQLI = "sql_injection"
RULE_XSS = "xss_attempt"
RULE_PRIV_ESC = "privilege_escalation"
RULE_SUSPICIOUS_UA = "suspicious_user_agent"

# Database table names
TABLE_FINDINGS = "findings"
TABLE_SESSIONS = "sessions"

# Default DB filename
DEFAULT_DB_PATH = "nullbyte.db"

# Export formats
EXPORT_JSON = "json"
EXPORT_CSV = "csv"

# CLI output formats
FMT_TABLE = "table"
FMT_JSON = "json"
FMT_MINIMAL = "minimal"

# Geo-IP API endpoint (free tier, no key required)
GEO_IP_API_URL = "http://ip-api.com/json/{ip}?fields=country,city,isp,proxy,hosting"

# Risk score weights per severity
RISK_WEIGHTS = {
    "LOW": 1,
    "MEDIUM": 5,
    "HIGH": 20,
    "CRITICAL": 50,
}

# Max risk score cap
MAX_RISK_SCORE = 100

# Live watch poll interval (seconds)
WATCH_POLL_INTERVAL = 0.5
