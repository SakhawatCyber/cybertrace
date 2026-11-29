#!/usr/bin/env python3
"""CyberTrace: lab security-event correlation prototype (Python 3 standard library only).

  python3 cybertrace.py demo             create synthetic lab logs in ./lab_logs
  python3 cybertrace.py run --dir DIR    collect -> correlate -> alerts -> timeline -> report

Reads any *.log file in DIR. Recognises sshd, sudo, ufw (UFW BLOCK) and
Apache/nginx combined access-log lines, whatever the file is called.
"""
import argparse, html, json, re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

MITRE = {'R1': 'T1110 Brute Force', 'R2': 'T1078 Valid Accounts', 'R3': 'T1548.003 Sudo and Sudo Caching',
         'R4': 'T1046 Network Service Discovery', 'R5': 'T1190 Exploit Public-Facing Application',
         'R6': 'T1595 Active Scanning'}
REC = {'R1': 'Disable SSH password login, use keys, and add rate limiting (fail2ban).',
       'R2': 'Reset the account password, revoke sessions and keys, and review authorized_keys.',
       'R3': 'Review every sudo command run, and check for new users, cron jobs and other persistence.',
       'R4': 'Block the source IP at the firewall and review which services are exposed.',
       'R5': 'Validate input in the targeted app, add WAF rules, and check logs for data access.',
       'R6': 'Rate-limit or block the scanner and make sure no sensitive files are web-accessible.'}
SEV = {'medium': 1, 'high': 2, 'critical': 3}


@dataclass
class Event:
    ts: datetime
    kind: str
    ref: str
    raw: str
    ip: str = ''
    user: str = ''
    dport: int = 0
    status: int = 0
    detail: str = ''


@dataclass
class Alert:
    rid: str
    title: str
    sev: str
    ip: str
    start: datetime
    end: datetime
    why: str
    evidence: list
    user: str = ''


# ---------- 1. Collect ----------
TS_ISO = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)')
TS_SYS = re.compile(r'^([A-Z][a-z]{2})\s+(\d+)\s+(\d\d:\d\d:\d\d)')
SSH_FAIL = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+)')
SSH_OK = re.compile(r'Accepted (?:password|publickey) for (\S+) from (\S+)')
SUDO = re.compile(r'sudo:\s+(\S+)\s+:.*COMMAND=(.*)')
UFW = re.compile(r'UFW BLOCK.*SRC=(\S+).*DPT=(\d+)')
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')
SIG = re.compile(r"union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|\.\./|/etc/passwd|<script|/\.env", re.I)


def parse_ts(line):
    m = TS_ISO.match(line)
    if m:
        return datetime.fromisoformat(m.group(1))
    m = TS_SYS.match(line)
    if m:
        return datetime.strptime(f'{datetime.now().year} {m[1]} {m[2]} {m[3]}', '%Y %b %d %H:%M:%S')
    return None


def parse_line(line, ref):
    raw = line.strip()
    m = WEB.match(line)
    if m:
        ts = datetime.strptime(m[2].split()[0], '%d/%b/%Y:%H:%M:%S')
        return Event(ts, 'web', ref, raw, ip=m[1], status=int(m[5]), detail=f'{m[3]} {unquote(m[4])}')
    ts = parse_ts(line)
    if not ts:
        return None
    if m := SSH_FAIL.search(line):
        return Event(ts, 'ssh_fail', ref, raw, ip=m[2], user=m[1])
    if m := SSH_OK.search(line):
        return Event(ts, 'ssh_ok', ref, raw, ip=m[2], user=m[1])
    if m := SUDO.search(line):
        return Event(ts, 'sudo', ref, raw, user=m[1], detail=m[2].strip())
    if m := UFW.search(line):
        return Event(ts, 'fw_block', ref, raw, ip=m[1], dport=int(m[2]))
    return None


def collect(d):
    events, files = [], list(Path(d).glob('*.log'))
    for p in sorted(files):
        for i, line in enumerate(p.read_text(errors='replace').splitlines(), 1):
            e = parse_line(line, f'{p.name}:{i}')
            if e:
                events.append(e)
    return sorted(events, key=lambda e: e.ts), len(files)


# ---------- 2. Correlate ----------
def window(evs, n, secs):
    """First burst of >= n events that fit inside `secs` seconds."""
    for i in range(len(evs)):
        j = i
        while j < len(evs) and (evs[j].ts - evs[i].ts).total_seconds() <= secs:
            j += 1
        if j - i >= n:
            return evs[i:j]
    return None


def span(w):
    return int((w[-1].ts - w[0].ts).total_seconds())


def detect(ev):
    A, grp = [], defaultdict(list)
    for e in ev:
        grp[(e.kind, e.ip)].append(e)
    for (kind, ip), l in grp.items():
        if kind == 'fw_block':
            w = window(l, 8, 60)
            ports = sorted({e.dport for e in w}) if w else []
            if len(ports) >= 8:
                A.append(Alert('R4', 'Port scan', 'high', ip, w[0].ts, w[-1].ts,
                               f'{len(ports)} different ports were blocked for {ip} within {span(w)}s '
                               f'(rule: 8+ ports in 60s). Ports: {", ".join(map(str, ports))}.', w))
        elif kind == 'ssh_fail':
            w = window(l, 5, 120)
            if w:
                users = ', '.join(sorted({e.user for e in w}))
                A.append(Alert('R1', 'SSH brute force', 'high', ip, w[0].ts, w[-1].ts,
                               f'{len(w)} failed SSH logins from {ip} within {span(w)}s '
                               f'(rule: 5+ in 120s). Accounts tried: {users}.', w))
        elif kind == 'web':
            sig = [e for e in l if SIG.search(e.detail)]
            if sig:
                A.append(Alert('R5', 'Web attack signatures', 'high', ip, sig[0].ts, sig[-1].ts,
                               f'{len(sig)} request(s) from {ip} contain injection, traversal or '
                               f'sensitive-file patterns.', sig[:6]))
            w = window([e for e in l if e.status in (403, 404)], 10, 60)
            if w:
                A.append(Alert('R6', 'Web scanning', 'medium', ip, w[0].ts, w[-1].ts,
                               f'{len(w)} requests from {ip} returned 403/404 within {span(w)}s '
                               f'(rule: 10+ in 60s), which is typical of directory brute-forcing.', w))
    # Chain rules: brute force -> success -> sudo
    for a in [a for a in A if a.rid == 'R1']:
        ok = [e for e in ev if e.kind == 'ssh_ok' and e.ip == a.ip and 0 <= (e.ts - a.end).total_seconds() <= 600]
        if not ok:
            continue
        o = ok[0]
        gap = int((o.ts - a.end).total_seconds())
        A.append(Alert('R2', 'Successful login after brute force', 'critical', a.ip, o.ts, o.ts,
                       f'{o.user} logged in from {a.ip} {gap}s after the brute-force burst ended. '
                       f'A success right after many failures usually means the password was guessed.',
                       a.evidence[-3:] + [o], o.user))
        sud = [e for e in ev if e.kind == 'sudo' and e.user == o.user and 0 <= (e.ts - o.ts).total_seconds() <= 900]
        if sud:
            A.append(Alert('R3', 'Privileged commands after suspected compromise', 'critical', a.ip,
                           sud[0].ts, sud[-1].ts,
                           f'{o.user} ran {len(sud)} sudo command(s) within {span([o] + sud)}s of that login.',
                           [o] + sud, o.user))
    return sorted(A, key=lambda a: a.start)


def incidents(A):
    g = defaultdict(list)
    for a in A:
        g[a.ip].append(a)
    out = [dict(ip=ip, alerts=l, sev=max((a.sev for a in l), key=SEV.get), start=l[0].start,
                end=max(a.end for a in l)) for ip, l in g.items()]
    return sorted(out, key=lambda i: (-SEV[i['sev']], i['start']))


def chain(inc):
    return ' -> '.join(a.title for a in inc['alerts'])


# ---------- 3. Timeline + report ----------
def timeline_text(inc):
    t0 = inc['start']
    return [f'{a.start:%H:%M:%S}  +{int((a.start - t0).total_seconds()):>4}s  [{MITRE[a.rid].split()[0]}] {a.title}'
            for a in inc['alerts']]


def render(incs, n_ev, n_files):
    h = html.escape
    o = ['<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
         '<title>CyberTrace Investigation Report</title><style>'
         'body{font:16px/1.6 system-ui,sans-serif;max-width:920px;margin:24px auto;padding:0 16px;color:#14202e}'
         'h1{margin-bottom:0}.m{color:#58697c;margin-top:4px}table{border-collapse:collapse;width:100%}'
         'td,th{border:1px solid #d3dce6;padding:6px 10px;text-align:left}'
         '.b{display:inline-block;padding:1px 10px;border-radius:99px;color:#fff;font-size:.85rem}'
         '.b.critical{background:#b01030}.b.high{background:#c25a00}.b.medium{background:#2f5d8a}'
         '.al{border:1px solid #d3dce6;border-left:6px solid #2f5d8a;border-radius:8px;padding:10px 14px;margin:12px 0}'
         '.al.critical{border-left-color:#b01030}.al.high{border-left-color:#c25a00}'
         'pre{background:#f0f3f7;padding:8px;overflow-x:auto;font-size:.8rem;white-space:pre-wrap;word-break:break-all}'
         '@media print{body{margin:0}}</style>',
         '<h1>CyberTrace Investigation Report</h1>',
         f'<p class=m>Generated {datetime.now():%Y-%m-%d %H:%M} | {n_ev} events from {n_files} log file(s) | '
         f'{len(incs)} incident(s)</p><h2>Summary</h2><table><tr><th>Source IP<th>Severity<th>Window<th>Attack chain</tr>']
    for i in incs:
        o.append(f'<tr><td>{h(i["ip"])}<td><span class="b {i["sev"]}">{i["sev"]}</span>'
                 f'<td>{i["start"]:%H:%M:%S} to {i["end"]:%H:%M:%S}<td>{h(chain(i))}</tr>')
    o.append('</table>')
    for n, i in enumerate(incs, 1):
        o.append(f'<h2>Incident {n}: {h(i["ip"])} <span class="b {i["sev"]}">{i["sev"]}</span></h2><h3>Timeline</h3><ol>')
        o += [f'<li>{h(t)}</li>' for t in timeline_text(i)]
        o.append('</ol><h3>Alerts and evidence</h3>')
        for a in i['alerts']:
            o.append(f'<div class="al {a.sev}"><b>{h(a.title)}</b> <span class="b {a.sev}">{a.sev}</span><br>'
                     f'<small>{h(MITRE[a.rid])} | rule {a.rid}</small><p><b>Why this fired:</b> {h(a.why)}</p>'
                     f'<b>Evidence ({len(a.evidence)}):</b><pre>' +
                     h('\n'.join(f'{e.ref}  {e.raw}' for e in a.evidence)) +
                     f'</pre><b>Recommended action:</b> {h(REC[a.rid])}</div>')
    o.append('<p class=m>Rule-based correlation on lab data. Treat findings as leads for an analyst to verify.</p>')
    return ''.join(o)


def run(d, out):
    ev, nf = collect(d)
    if not ev:
        raise SystemExit(f'No recognisable events found in {d}. Put *.log files there (or run: demo).')
    incs = incidents(detect(ev))
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'report.html').write_text(render(incs, len(ev), nf), encoding='utf-8')
    (out / 'alerts.json').write_text(json.dumps(
        [dict(ip=i['ip'], severity=i['sev'], chain=chain(i), alerts=[dict(
            rule=a.rid, title=a.title, severity=a.sev, mitre=MITRE[a.rid], start=a.start, end=a.end,
            why=a.why, evidence=[e.ref for e in a.evidence]) for a in i['alerts']]) for i in incs],
        indent=2, default=str), encoding='utf-8')
    print(f'Collected {len(ev)} events from {nf} file(s); {len(incs)} incident(s).\n')
    for n, i in enumerate(incs, 1):
        print(f'Incident {n}  {i["ip"]}  [{i["sev"].upper()}]\n  {chain(i)}')
        for t in timeline_text(i):
            print('   ', t)
        print()
    print(f'Report: {out / "report.html"}\nJSON:   {out / "alerts.json"}')


# ---------- Demo data ----------
def demo(d):
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    t0 = datetime.now().replace(microsecond=0) - timedelta(hours=1)
    iso = lambda s: (t0 + timedelta(seconds=s)).strftime('%Y-%m-%dT%H:%M:%S+06:00')
    web = lambda s: (t0 + timedelta(seconds=s)).strftime('%d/%b/%Y:%H:%M:%S +0600')
    A, atk = [], '203.0.113.50'
    A.append(f'{iso(10)} kali sshd[811]: Accepted publickey for kali from 10.0.0.5 port 40222 ssh2')
    A.append(f'{iso(30)} kali sshd[823]: Failed password for kali from 10.0.0.5 port 40310 ssh2')
    for i, u in enumerate(['admin', 'root', 'kali', 'test', 'oracle', 'kali', 'kali', 'kali']):
        pre = '' if u in ('root', 'kali') else 'invalid user '
        A.append(f'{iso(300 + i * 4)} kali sshd[901]: Failed password for {pre}{u} from {atk} port {51000 + i} ssh2')
    A.append(f'{iso(345)} kali sshd[915]: Accepted password for kali from {atk} port 51030 ssh2')
    A.append(f'{iso(400)} kali sudo:     kali : TTY=pts/1 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow')
    A.append(f'{iso(420)} kali sudo:     kali : TTY=pts/1 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/sbin/useradd -m backdoor')
    F = [f'{iso(2 * i)} kali kernel: [UFW BLOCK] IN=eth0 OUT= SRC={atk} DST=10.0.0.20 PROTO=TCP SPT=4444 DPT={p}'
         for i, p in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3306])]
    W = [f'10.0.0.5 - - [{web(20)}] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"']
    for i, (p, c) in enumerate([('/robots.txt', 404), ('/.env', 404), ('/admin', 404), ('/wp-login.php', 404),
                                ("/index.php?id=1' OR '1'='1", 200), ('/download?f=../../etc/passwd', 403)]):
        W.append(f'{atk} - - [{web(60 + i)}] "GET {p} HTTP/1.1" {c} 230 "-" "curl/8.5"')
    for i in range(12):
        W.append(f'198.51.100.7 - - [{web(100 + i)}] "GET /backup{i}.zip HTTP/1.1" 404 0 "-" "gobuster/3.6"')
    (d / 'auth.log').write_text('\n'.join(A) + '\n')
    (d / 'ufw.log').write_text('\n'.join(F) + '\n')
    (d / 'access.log').write_text('\n'.join(W) + '\n')
    print(f'Demo logs written to {d}/ (auth.log, ufw.log, access.log)')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    sp.add_parser('demo').add_argument('--dir', default='lab_logs')
    r = sp.add_parser('run')
    r.add_argument('--dir', default='lab_logs')
    r.add_argument('--out', default='cybertrace_out')
    a = ap.parse_args()
    demo(a.dir) if a.cmd == 'demo' else run(a.dir, a.out)
