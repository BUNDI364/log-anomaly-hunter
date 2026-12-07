"""Rule-based detectors. Each returns a list of findings (dicts)."""
from collections import defaultdict
from datetime import timedelta

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SUSPICIOUS_PATHS = ("/.env", "/.git", "/wp-login", "/wp-admin", "/phpmyadmin",
                    "/admin", "/etc/passwd", "../", "/xmlrpc.php", "/cgi-bin", "/shell")
SCANNER_UAS = ("sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster", "wpscan", "hydra")


def finding(rule, severity, ip, summary, count=0, evidence=None):
    return {"rule": rule, "severity": severity, "ip": ip, "summary": summary,
            "count": count, "evidence": (evidence or [])[:3]}


def ssh_bruteforce(events, threshold=5, window_min=5):
    by_ip = defaultdict(list)
    for e in events:
        if e["type"] in ("ssh_fail", "ssh_invalid"):
            by_ip[e["ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["ts"])
        left = 0
        for right in range(len(evs)):
            while evs[right]["ts"] - evs[left]["ts"] > timedelta(minutes=window_min):
                left += 1
            n = right - left + 1
            if n >= threshold:
                out.append(finding("ssh_bruteforce", "high", ip,
                                   f"{n}+ failed SSH logins from {ip} within {window_min} min",
                                   len(evs), [e["raw"] for e in evs]))
                break
    return out


def success_after_failures(events, min_fails=3, window_min=15):
    out = []
    fails = defaultdict(list)
    for e in sorted(events, key=lambda e: e["ts"]):
        if e["type"] in ("ssh_fail", "ssh_invalid"):
            fails[e["ip"]].append(e)
        elif e["type"] == "ssh_ok":
            recent = [f for f in fails[e["ip"]] if e["ts"] - f["ts"] <= timedelta(minutes=window_min)]
            if len(recent) >= min_fails:
                out.append(finding("success_after_failures", "critical", e["ip"],
                                   f"Successful login for '{e['user']}' from {e['ip']} after {len(recent)} recent failures (possible compromise)",
                                   len(recent), [e["raw"]]))
    return out


def username_spraying(events, min_users=4):
    users = defaultdict(set)
    for e in events:
        if e["type"] in ("ssh_fail", "ssh_invalid"):
            users[e["ip"]].add(e["user"])
    return [finding("username_spraying", "medium", ip,
                    f"{ip} tried {len(u)} different usernames", len(u))
            for ip, u in users.items() if len(u) >= min_users]


def off_hours_login(events, start=0, end=5):
    return [finding("off_hours_login", "low", e["ip"],
                    f"Login for '{e['user']}' at {e['ts'].strftime('%H:%M')} (outside normal hours)",
                    1, [e["raw"]])
            for e in events if e["type"] == "ssh_ok" and start <= e["ts"].hour < end]


def sudo_failures(events, threshold=3):
    by_user = defaultdict(list)
    for e in events:
        if e["type"] == "sudo_fail":
            by_user[e["user"]].append(e)
    return [finding("sudo_failures", "medium", None,
                    f"{len(v)} failed sudo attempts by '{u}'", len(v), [x["raw"] for x in v])
            for u, v in by_user.items() if len(v) >= threshold]


def web_scanning(events, error_threshold=15):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        errs = [e for e in evs if e["status"] in (401, 403, 404)]
        if len(errs) >= error_threshold:
            out.append(finding("web_scanning", "medium", ip,
                               f"{len(errs)} 4xx responses for {ip} (directory/vuln scanning)",
                               len(errs), [e["raw"] for e in errs]))
    return out


def suspicious_requests(events):
    seen = {}
    for e in events:
        p = e["path"].lower()
        if any(s in p for s in SUSPICIOUS_PATHS):
            f = seen.setdefault(e["ip"], finding("suspicious_paths", "high", e["ip"],
                                f"{e['ip']} requested sensitive/exploit paths", 0, []))
            f["count"] += 1
            if len(f["evidence"]) < 3:
                f["evidence"].append(e["raw"])
    return list(seen.values())


def scanner_user_agents(events):
    seen = {}
    for e in events:
        ua = e["ua"].lower()
        hit = next((s for s in SCANNER_UAS if s in ua), None)
        if hit and e["ip"] not in seen:
            seen[e["ip"]] = finding("scanner_user_agent", "high", e["ip"],
                                    f"{e['ip']} used known attack tool user agent ({hit})", 1, [e["raw"]])
    return list(seen.values())


AUTH_DETECTORS = [ssh_bruteforce, success_after_failures, username_spraying, off_hours_login, sudo_failures]
WEB_DETECTORS = [web_scanning, suspicious_requests, scanner_user_agents]


def run_detectors(events, fmt):
    dets = AUTH_DETECTORS if fmt == "auth" else WEB_DETECTORS
    findings = [f for d in dets for f in d(events)]
    return sorted(findings, key=lambda f: -SEVERITY_ORDER[f["severity"]])
