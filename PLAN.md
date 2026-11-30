# Week plan

## Run this (Day 2 — needs Docker and a browser, so it runs on my Mac)

The writeups, the exploit script and the threat-model update are already done. These steps bring the lab up and capture the proof. Run them from this folder with Docker Desktop open.

```bash
# 1. start the vulnerable shop
docker compose up -d juice-shop
#    wait ~20s, then check it's up: open http://localhost:3000

# 2. first ZAP baseline scan (passive). report lands in reports/
./scripts/zap-baseline.sh

# 3. prove F-01: SQL injection login bypass (should print "logged in ... as admin@juice-sh.op")
./scripts/exploit-login-sqli.sh
```

Then do the two things a script can't, and screenshot each into `reports/`:

- **F-01 in the UI:** on the login page enter email `' OR 1=1--` and any password → logged in as admin. Screenshot it.
- **F-02 XSS:** in the search box type  `<iframe src="javascript:alert('xss')">`  and run the search → an alert pops. Screenshot it. (Same thing via URL: `http://localhost:3000/#/search?q=<iframe src="javascript:alert('xss')">`.)

When done: `docker compose down`.

---

Goal: by the end of the week, a public repo with a working lab, a threat model, 5+ documented findings with fixes, and security checks running on every push.

- [x] Day 1: set up the repo, Docker setup, threat model draft
- [x] Day 2 (start): run Juice Shop and the first ZAP scan
- [x] Day 2: first exploits (SQL injection on login, XSS in search), write them up in findings.md
- [ ] Day 3: broken access control and the admin area, CVSS score for every finding
- [ ] Day 4: Semgrep and ZAP in GitHub Actions, block the build on high-severity findings
- [ ] Day 5: fixes: how each weakness is prevented, with code examples
- [ ] Day 6: change one thing myself, without AI (interview story)
- [ ] Day 7: LEARNINGS.md, README screenshots, Word study guide, LinkedIn post
