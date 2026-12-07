from pathlib import Path
from loghunter.parsers import parse_file, parse_auth_line, parse_web_line
from loghunter.detectors import run_detectors

S = Path(__file__).parent.parent / "samples"


def rules(findings):
    return {f["rule"] for f in findings}


def test_parse_auth_line_failed():
    ev = parse_auth_line("Dec  6 02:14:01 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", 2026)
    assert ev["type"] == "ssh_fail" and ev["ip"] == "1.2.3.4"


def test_parse_web_line():
    ev = parse_web_line('1.2.3.4 - - [06/Dec/2026:11:00:00 +0000] "GET /a HTTP/1.1" 404 1 "-" "curl"')
    assert ev["status"] == 404 and ev["path"] == "/a"


def test_auth_sample_findings():
    f = run_detectors(parse_file(S / "auth.log", "auth", 2026), "auth")
    r = rules(f)
    assert {"ssh_bruteforce", "success_after_failures", "username_spraying", "sudo_failures"} <= r
    assert f[0]["severity"] == "critical"


def test_web_sample_findings():
    f = run_detectors(parse_file(S / "access.log", "web"), "web")
    assert {"web_scanning", "suspicious_paths", "scanner_user_agent"} <= rules(f)


def test_clean_log_has_no_findings(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("Dec  6 09:30:11 h sshd[1]: Accepted publickey for bundi from 1.1.1.1 port 1 ssh2\n")
    assert run_detectors(parse_file(p, "auth", 2026), "auth") == []
