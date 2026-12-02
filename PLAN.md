# Week plan

## Run this on my Mac (needs Docker + a browser)

The writeups, scripts and threat-model updates are done. These steps bring the lab up and capture the proof. Run from this folder with Docker Desktop open.

```bash
# start the vulnerable shop
docker compose up -d juice-shop            # then open http://localhost:3000

# day 2 - first passive scan (report lands in reports/)
./scripts/zap-baseline.sh

# day 2 - login SQLi bypass (should log in as admin@juice-sh.op)
./scripts/exploit-login-sqli.sh

# day 3 - broken access control: list all users, read a stranger's basket, UNION-dump the db
./scripts/exploit-access-control.sh
```

Screenshots to grab into `reports/` (the things a script can't show):
- **F-01** login page: email `' OR 1=1--`, any password -> logged in as admin.
- **F-02** search box: `<iframe src="javascript:alert('xss')">` -> alert pops.
- **F-05** open `http://localhost:3000/#/administration` while logged in -> the user list / feedback admin page.

When done: `docker compose down`.

## Run this for day 4 (the CI pipeline)

The workflow is written and checked. These steps prove it works.

```bash
# no docker needed: parse the workflow and rules file locally
./scripts/validate-ci.sh

# optional, needs docker: run semgrep the same way CI does
docker run --rm -v "$(pwd):/src" semgrep/semgrep semgrep scan \
  --config p/owasp-top-ten --config p/javascript --config p/typescript /src

# push to run it for real; watch it under the repo's Actions tab
git push
```

After the first green run: in GitHub, Settings -> Branches -> add a rule for `main` ->
"Require status checks to pass" -> pick **security gate**. Now nothing merges past a
high-severity finding.

---

Goal: by the end of the week, a public repo with a working lab, a threat model, 5+ documented findings with fixes, and security checks running on every push.

- [x] Day 1: set up the repo, Docker setup, threat model draft
- [x] Day 2 (start): run Juice Shop and the first ZAP scan
- [x] Day 2: first exploits (SQL injection on login, XSS in search), write them up in findings.md
- [x] Day 3: broken access control and the admin area, CVSS score for every finding
- [x] Day 4: Semgrep and ZAP in GitHub Actions, block the build on high-severity findings
- [ ] Day 5: fixes: how each weakness is prevented, with code examples
- [ ] Day 6: change one thing myself, without AI (interview story)
- [ ] Day 7: LEARNINGS.md, README screenshots, Word study guide, LinkedIn post
