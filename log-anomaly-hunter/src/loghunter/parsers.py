"""Parsers that turn raw log lines into simple event dicts."""
import re
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

AUTH_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+\S+\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
FAILED_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d\.]+)")
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d\.]+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d\.]+)")
SUDO_FAIL_RE = re.compile(r"(?P<user>\S+)\s*:.*authentication failure|(?P<user2>\S+)\s*:\s*\d+ incorrect password attempt")

WEB_RE = re.compile(r'^(?P<ip>[\d\.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?')


def parse_auth_line(line, year=None):
    m = AUTH_RE.match(line.strip())
    if not m:
        return None
    year = year or datetime.now().year
    ts = datetime(year, MONTHS[m["mon"]], int(m["day"]),
                  *map(int, m["time"].split(":")))
    msg = m["msg"]
    base = {"kind": "auth", "ts": ts, "raw": line.strip()}
    for regex, etype in ((FAILED_RE, "ssh_fail"), (ACCEPTED_RE, "ssh_ok"), (INVALID_RE, "ssh_invalid")):
        hit = regex.search(msg)
        if hit:
            return {**base, "type": etype, "user": hit["user"], "ip": hit["ip"]}
    if m["proc"] == "sudo" and SUDO_FAIL_RE.search(msg):
        return {**base, "type": "sudo_fail", "user": msg.split(":")[0].strip(), "ip": None}
    return None


def parse_web_line(line):
    m = WEB_RE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
    return {"kind": "web", "type": "request", "ts": ts, "ip": m["ip"],
            "method": m["method"], "path": m["path"], "status": int(m["status"]),
            "ua": m["ua"] or "", "raw": line.strip()}


def parse_file(path, fmt, year=None):
    events = []
    with open(path, errors="replace") as fh:
        for line in fh:
            ev = parse_auth_line(line, year) if fmt == "auth" else parse_web_line(line)
            if ev:
                events.append(ev)
    return events
