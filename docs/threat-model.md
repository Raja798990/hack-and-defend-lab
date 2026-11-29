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

To do: fill in what I actually find during the week.
