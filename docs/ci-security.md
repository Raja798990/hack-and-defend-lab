# CI security pipeline (Day 4)

The point of this day: stop the weaknesses in `findings.md` from ever coming back by checking for them automatically on every push, and failing the build when a high-severity one shows up. This is the "shift left" idea - catch bugs in the pipeline, not in production.

The workflow is `.github/workflows/security.yml`. It runs on every push and pull request, plus once a week (a dependency can turn vulnerable with no code change).

## The two tools, and why both

Static and dynamic analysis find different things, so I run both.

- **Semgrep (SAST)** reads the source code and matches risky patterns - SQL built by string concatenation, a sanitizer being bypassed. This is exactly the shape of F-01 (login SQLi), F-02 (XSS), and F-06 (UNION SQLi). It needs no running app.
- **ZAP (DAST)** runs the app and probes it from the outside, the way an attacker would. I use the **baseline** scan, which is passive: it only looks at normal traffic, so it's fast enough for every push. Passive means it catches configuration and header problems (OWASP A05), not the injection bugs - those need an active scan (below).

## What blocks the build ("high severity")

A green run is a required check; a red one blocks the merge.

| Tool | Blocks on | How |
|---|---|---|
| Semgrep | any finding at `ERROR` severity (SARIF level `error`) | the `block on high severity` step counts them with `jq` and exits 1 if any |
| ZAP | any alert marked `FAIL` in `.zap/rules.tsv` | `fail_action: true` + `-I` (so `WARN` alerts report but don't block) |

Lower-severity Semgrep findings and ZAP `WARN` alerts still show up (in the Security tab and the scan log) - they just don't fail the build. That keeps the gate meaningful instead of noisy.

The `security gate` job depends on both scans and is green only if both pass. That's the single status check to turn on under branch protection (Settings -> Branches -> Require status checks), so nothing merges past a high-severity finding.

## Mapping to the findings and the threat model

| Finding | OWASP | Caught by |
|---|---|---|
| F-01 login SQLi | A03 Injection | Semgrep (string-built query) |
| F-02 search XSS | A03 Injection | Semgrep (`bypassSecurityTrustHtml`) |
| F-03 user list, no role check | A01 Broken Access Control | code review / active scan (authz is hard to catch statically) |
| F-04 basket IDOR | A01 Broken Access Control | code review / active scan |
| F-05 client-only admin guard | A01 Broken Access Control | code review |
| F-06 search UNION SQLi | A03 Injection | Semgrep (string-built query) |
| missing CSP / headers | A05 Security Misconfiguration | ZAP baseline |

Honest limits: SAST is good at injection patterns and weak at authorization (F-03/F-04/F-05 are logic, not a pattern), and the passive ZAP scan won't trigger the SQLi/XSS itself. Those access-control bugs are the reason code review stays in the loop.

## Running the active scan too (optional, slower)

The baseline is passive. To actually exercise the injection and XSS from the outside, swap in the full active scan - it attacks the running app, so it's slower and only belongs on a schedule or a manual run, never on every push:

```yaml
  # replace the zap baseline step with:
  - uses: zaproxy/action-full-scan@v0.12.0
    with:
      target: http://localhost:3000
      rules_file_name: .zap/rules.tsv
      fail_action: true
      allow_issue_writing: false
```

## Checking it locally

`./scripts/validate-ci.sh` parses the workflow YAML, confirms the three jobs are there, and checks the rules file is well formed. No Docker needed - it's the quick pre-push check. The real scans run in GitHub Actions (or locally with Docker, see PLAN.md).
