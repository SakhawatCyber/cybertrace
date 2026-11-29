# CyberTrace (prototype)

Lab security-event correlation for Kali Linux. Python 3 standard library only, no install step.

## Pipeline
1. **Collect**: parses sshd, sudo, UFW and Apache/nginx access-log lines from any `*.log` file in a folder
2. **Correlate**: 6 rules plus a chain rule (brute force -> successful login -> sudo)
3. **Explain**: every alert has a plain-language "why", MITRE ATT&CK ID, evidence lines (file:line) and a recommended action
4. **Timeline**: ordered attack stages per source IP
5. **Report**: `report.html` (print to PDF) and `alerts.json`

## Run
    python3 cybertrace.py demo          # synthetic lab logs -> ./lab_logs
    python3 cybertrace.py run           # analyze ./lab_logs -> ./cybertrace_out
    firefox cybertrace_out/report.html

Your own lab logs: `python3 cybertrace.py run --dir /path/to/logs`
(on Kali with journald: `journalctl -u ssh --since today > lab_logs/ssh.log`)

## Rules
| ID | Detects | MITRE |
|----|---------|-------|
| R1 | 5+ failed SSH logins in 120s from one IP | T1110 |
| R2 | Successful login within 10 min after R1 | T1078 |
| R3 | sudo by that account within 15 min | T1548.003 |
| R4 | 8+ distinct ports blocked in 60s | T1046 |
| R5 | SQLi / traversal / sensitive-file patterns in web requests | T1190 |
| R6 | 10+ 403/404 responses in 60s | T1595 |

## Limits
Rule-based, thresholds are fixed, timezone offsets are ignored. Use only on logs from systems you own or are authorised to analyze.
