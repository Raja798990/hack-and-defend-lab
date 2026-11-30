# Findings

Each weakness I found in the local Juice Shop (v20.5.0), how I exploited it, how bad it is, and how I'd fix it. Everything was done against http://localhost:3000 on my own laptop.

CVSS scores are CVSS v3.1. I link each finding to the 2021 OWASP Top 10.

| # | Weakness | OWASP Top 10 | CVSS | Severity |
|---|---|---|---|---|
| F-01 | SQL injection in login lets me sign in as admin | A03:2021 Injection | 9.8 | Critical |
| F-02 | Reflected/DOM XSS in the product search | A03:2021 Injection | 6.1 | Medium |

---

## F-01 — SQL injection in the login form (admin takeover)

**OWASP:** A03:2021 – Injection
**CVSS v3.1:** 9.8 (Critical) — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
**Where:** `POST /rest/user/login`, server code in `routes/login.ts`

### What's wrong
The login query is built by pasting the email straight into a SQL string:

```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

Whatever I type in the email field becomes part of the query. So I can end the string early and comment out the password check.

### How I exploited it
In the login form I put this in the email box and anything in the password box:

```
email:    ' OR 1=1--
password: anything
```

The query the server runs becomes:

```sql
SELECT * FROM Users WHERE email = '' OR 1=1--' AND password = '...' AND deletedAt IS NULL
```

`-- ` comments out the rest, so the `AND password` check is gone. `OR 1=1` matches every row. Because the code uses `{ plain: true }` it takes the **first** user, which is `admin@juice-sh.op`. I'm logged in as admin with a valid token.

Same thing from the command line (this is what `scripts/exploit-login-sqli.sh` does):

```bash
curl -s http://localhost:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  --data '{"email":"'\'' OR 1=1--","password":"x"}'
```

A JSON response with an `authentication.token` and `umail: admin@juice-sh.op` means it worked. An `Invalid email or password` means it didn't.

**Evidence to capture:** screenshot of being logged in as admin, and the curl response showing the token. Save under `reports/`.

### Why it matters
No account, no password, straight to the admin user. From there an attacker reads and changes every other user's data and reaches the admin area (see Day 3). This is about as bad as it gets, which is why it scores 9.8.

### Fix
Never build SQL by string concatenation. Let the database driver handle the value as data, not code. With Sequelize, use the model finder or bound parameters:

```ts
// safe: email is passed as a parameter, not pasted into the SQL text
const user = await UserModel.findOne({
  where: { email: req.body.email, deletedAt: null }
})
if (!user || user.password !== security.hash(req.body.password)) {
  return res.status(401).send(res.__('Invalid email or password.'))
}
```

Passwords should also be checked with a slow salted hash (bcrypt/argon2), not the app's fast `hash()`. Defense in depth: input validation on the email field, rate limiting and lockout on the login route.

---

## F-02 — Cross-site scripting in the product search

**OWASP:** A03:2021 – Injection (XSS)
**CVSS v3.1:** 6.1 (Medium) — `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
**Where:** search box / `#/search?q=...`, frontend code in `frontend/src/app/search-result/search-result.component.ts`

### What's wrong
The search term from the URL is marked as trusted HTML before it's shown:

```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```

`bypassSecurityTrustHtml` tells Angular "don't escape this, it's safe." It isn't — it's whatever I put in the `q` parameter. So any HTML or script I send is rendered as real markup in the page.

### How I exploited it
I searched for this (or opened the URL directly):

```
http://localhost:3000/#/search?q=<iframe src="javascript:alert(`xss`)">
```

The page drops that `<iframe>` into the DOM and the `javascript:` runs, popping an alert. Swap the alert for something real and it runs in the victim's browser: steal their token from local storage, act as them, or fake a login box.

**Evidence to capture:** screenshot of the alert box over the Juice Shop search results page. Save under `reports/`.

### Why it matters
It's one step below the SQLi: the attacker needs the victim to open a crafted link (that's the `UI:R` in the score), and the code runs in the victim's browser rather than on the server (that's why scope is `C` / changed). Realistic damage is session theft and impersonation, so I scored confidentiality and integrity as Low and left availability at None — 6.1.

### Fix
Don't bypass the sanitizer on user input. Let Angular escape it with normal interpolation, which treats it as text:

```html
<!-- template: Angular escapes this automatically -->
<h3>Search Results - {{ searchValue }}</h3>
```

```ts
// just store the string; no bypassSecurityTrustHtml
this.searchValue = queryParam
```

If some HTML really has to be rendered, sanitize it instead of trusting it:

```ts
this.searchValue = this.sanitizer.sanitize(SecurityContext.HTML, queryParam) ?? ''
```

Defense in depth: a `Content-Security-Policy` header that blocks inline script, so even a missed injection can't execute.

---

## Lead for Day 3
The search box is also injectable on the **server** side — `routes/search.ts` pastes the `q` value straight into a `SELECT ... FROM Products` query, which opens a UNION-based SQL injection that can read the users table. I'll write that up with the broken-access-control findings on Day 3.
