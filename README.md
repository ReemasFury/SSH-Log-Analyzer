cat > README.md << 'EOF'
# SSH Log Threat Analyzer

Real-time SSH brute-force detector and attacker IP blocklist generator.
Parses Linux `auth.log`, detects attack patterns using a configurable sliding-window algorithm, and outputs structured threat reports with iptables-ready IP blocklists — mimicking SIEM alert triage workflows.

## What It Detects

| Detection Type | Trigger | Severity |
|---|---|---|
| `BRUTE_FORCE` | N failed SSH logins from one IP within T seconds | MEDIUM / HIGH |
| `COMPROMISE` | Successful login from an IP with prior failures | CRITICAL |

## Quick Start

```bash
# Static analysis
python3 main.py --log logs/auth.log

# Tune thresholds
python3 main.py --log logs/auth.log --threshold 3 --window 120

# Real-time monitoring
sudo python3 main.py --mode live --log /var/log/auth.log
```

## Apply the Blocklist

```bash
sudo xargs -a blocklist/blocked_ips.txt -I{} iptables -I INPUT -s {} -j DROP
```

## Technologies
Python 3 · Regex · Sliding Window Algorithm · Linux auth.log · iptables
EOF
