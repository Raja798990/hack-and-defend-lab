# Threat model (STRIDE)

The system: Juice Shop, a web shop with accounts, a product catalogue, a basket, reviews and an admin area, running on localhost.

| Threat | Where it could happen | Example | First idea for a fix |
|---|---|---|---|
| Spoofing | login, password reset | guessing or bypassing a login | rate limiting, strong hashing, MFA |
| Tampering | basket, API requests | changing a price or quantity in a request | check everything on the server |
| Repudiation | orders, reviews | posting as someone else | logging with user ids |
| Information disclosure | error pages, API | stack traces, other users' data | generic errors, access checks |
| Denial of service | search, uploads | huge payloads | input limits |
| Elevation of privilege | admin area | normal user reaches admin pages | role checks on every route |

## What I've confirmed so far

Day 2 turned two of these from "could happen" into "does happen" on the local instance:

- **Spoofing (login):** confirmed. The login form is SQL-injectable, so I can sign in as admin with no password. See F-01 in `findings.md`. The "first idea for a fix" (strong hashing, rate limiting) still holds, but the real fix is parameterised queries.
- **Tampering / Elevation (client side):** confirmed as XSS. The product search renders attacker HTML in the victim's browser, which lets an attacker run script as that user. See F-02 in `findings.md`.

Still to confirm later in the week: broken access control on the admin area (Day 3), and the server-side SQL injection in the search route.
