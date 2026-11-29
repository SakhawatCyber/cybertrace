# CyberTrace (prototype)

Lab security-event correlation for Kali Linux. Python 3 standard library only, no install step.

CyberTrace collects security events from lab logs, finds relationships between them, raises **explainable alerts with evidence**, builds an **incident timeline**, and generates an **investigation report**.

## Pipeline
1. **Collect**: parses sshd, sudo, UFW and Apache/nginx access-log lines from any `*.log` file in a folder
2. **Correlate**: 6 detection rules plus a chain rule (brute force -> successful login -> sudo)
3. **Explain**: every alert has a plain-language "why", a MITRE ATT&CK ID, evidence lines (`file:line`) and a recommended action
4. **Timeline**: ordered attack stages per source IP
5. **Report**: `report.html` (print to PDF) and `alerts.json`

## Quick start
    git clone https://github.com/SakhawatCyber/cybertrace.git
    cd cybertrace
    python3 cybertrace.py demo          # synthetic lab logs -> ./lab_logs
    python3 cybertrace.py run           # analyze ./lab_logs  -> ./cybertrace_out
    firefox cybertrace_out/report.html

Your own lab logs: `python3 cybertrace.py run --dir /path/to/logs`
(on Kali with journald: `journalctl -u ssh --since today > mylogs/ssh.log`)

## Sample output
![CyberTrace investigation report](sample/screenshot.png)

The `sample/` folder holds the logs and the report produced by the demo run:
- `sample/lab_logs/` : synthetic auth, firewall and web logs (one attacker kill chain, one scanner, one legitimate user)
- `sample/report.html` : investigation report (download and open in a browser)
- `sample/alerts.json` : machine-readable alerts
![Real lab run on Metasploitable2: full attack chain](sample/real-lab-report.png)
Terminal output for the demo:

    Incident 1  203.0.113.50  [CRITICAL]
      Port scan -> Web attack signatures -> SSH brute force -> Successful login after brute force -> Privileged commands after suspected compromise
        +   0s  [T1046] Port scan
        +  61s  [T1190] Web attack signatures
        + 300s  [T1110] SSH brute force
        + 345s  [T1078] Successful login after brute force
        + 400s  [T1548.003] Privileged commands after suspected compromise

    Incident 2  198.51.100.7  [MEDIUM]
      Web scanning

The legitimate user (10.0.0.5) triggers no alert.

## Detection rules
| ID | Detects | MITRE ATT&CK |
|----|---------|--------------|
| R1 | 5+ failed SSH logins in 120s from one IP | T1110 |
| R2 | Successful login within 10 min after R1 | T1078 |
| R3 | sudo by that account within 15 min of the login | T1548.003 |
| R4 | 8+ distinct ports blocked in 60s | T1046 |
| R5 | SQLi / path traversal / sensitive-file patterns in web requests | T1190 |
| R6 | 10+ 403/404 responses in 60s | T1595 |

## Limitations
Rule-based with fixed thresholds; timezone offsets in log lines are ignored; findings are leads for an analyst to verify, not verdicts.

## Responsible use
Run it only on logs from systems you own or are authorised to analyze. The sample data is synthetic.

## Roadmap
- Wazuh / Suricata input
- Graphical timeline view
- LLM-written alert explanations
