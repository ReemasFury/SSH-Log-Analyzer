# ── SSH Log Threat Analyzer — Configuration ──────────────────────────────
# Edit these to tune detection sensitivity.

# Number of failed SSH attempts from a single IP within TIME_WINDOW_SECONDS
# that triggers a BRUTE_FORCE alert.
BRUTE_FORCE_THRESHOLD = 5

# Sliding window duration in seconds for attempt counting.
TIME_WINDOW_SECONDS = 60

# Attempt count at or above which a BRUTE_FORCE alert is upgraded to HIGH.
# Below this (but >= BRUTE_FORCE_THRESHOLD) → MEDIUM.
HIGH_SEVERITY_THRESHOLD = 10

# Default log file to analyze.
LOG_FILE = "/var/log/auth.log"

# Output directories (created automatically if they don't exist).
REPORT_DIR    = "reports"
BLOCKLIST_DIR = "blocklist"