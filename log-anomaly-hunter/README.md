# 🔎 Log Anomaly Hunter

A rule-based tool that scans Linux auth logs and web access logs and flags suspicious activity, with a severity and a plain-English reason for every finding. Built for defenders and learners. Zero dependencies, runs offline.

## Detections

| Log type | Rule | What it catches |
|---|---|---|
| auth | `ssh_bruteforce` | Many failed SSH logins from one IP in a short window |
| auth | `success_after_failures` | A successful login right after failures (possible compromise) |
| auth | `username_spraying` | One IP trying many different usernames |
| auth | `off_hours_login` | Logins at unusual hours |
| auth | `sudo_failures` | Repeated failed sudo attempts |
| web | `web_scanning` | Bursts of 401/403/404 responses |
| web | `suspicious_paths` | Requests for `/.env`, `/wp-login`, `../` and similar |
| web | `scanner_user_agent` | Known attack tools (sqlmap, nikto, etc.) |

## Quick start

```bash
git clone https://github.com/BUNDI364/log-anomaly-hunter.git
cd log-anomaly-hunter
pip install -e .
loghunter samples/auth.log --format auth --year 2026
loghunter samples/access.log --format web --json
```

Exit code is `1` when high or critical findings exist, so you can use it in scripts and CI.

## Tests

```bash
pip install -r requirements.txt
pytest
```

## Roadmap

- [ ] AI verdict layer: summarise findings and suggest next steps
- [ ] Baseline learning (flag deviations from normal per-user behaviour)
- [ ] GeoIP and threat-intel enrichment
- [ ] Windows event log support

## Disclaimer

For defensive use on logs you are authorised to analyse. Detection rules are heuristics and will produce false positives.
