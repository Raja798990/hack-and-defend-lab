# Hack-and-defend lab

I wanted to understand how web apps actually get broken into, and how you stop it. So I set up a deliberately vulnerable web shop on my laptop, attack it, and write down every weakness I find and how I'd fix it.

Everything runs locally in Docker. Nothing here touches a real website.

## What's in here

- `docker-compose.yml` runs [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) (the vulnerable shop) on http://localhost:3000
- `scripts/zap-baseline.sh` scans it with OWASP ZAP and saves the report in `reports/`
- `docs/threat-model.md` is my threat model (STRIDE): what could go wrong and where
- `docs/findings.md` lists each weakness I exploited, with a CVSS score and the fix
- `docs/findings-report.html` is the same findings as a single-page report you can open in a browser
- `.github/workflows/security.yml` runs Semgrep and a ZAP scan on every push and
  blocks the build on a high-severity finding; `docs/ci-security.md` explains it

## Run it

You need Docker Desktop.

```bash
docker compose up -d juice-shop
./scripts/zap-baseline.sh
```

Open http://localhost:3000 to see the shop. The ZAP report lands in `reports/`.

## Status

Week 1 of my portfolio plan, started December 2026. See `PLAN.md` for what's done and what's next.

## Known issues

- Juice Shop changes between versions, so some findings may not match a newer image.

## What I'd do next

- Add a small app of my own and run the same checks on it.
