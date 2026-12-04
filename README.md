# Week 02 — Authentication and Role-Based Access Control

A local web app for registering, logging in, logging out, and comparing User and Admin access. It uses Node.js, SQLite, and plain HTML and JavaScript. The server looks up your session and role before returning protected data.

## Run locally

1. Install Node.js 24.7 or later. There are no third-party packages to install.
2. Copy `.env.example` to `.env` (`cp .env.example .env` in Git Bash, or `Copy-Item .env.example .env` in PowerShell).
3. Set `ADMIN_PASSWORD` to a unique demo password of 12–128 characters. Keep the default username `admin` and port `3000` for the walkthrough.
4. Run `npm start` and open http://127.0.0.1:3000.
5. Register a separate account using **Create account**. Log in with that account to test the User role. Log out before switching to the Admin account from your environment file.
6. Run `npm test` for automated QA and `npm run inspect` after startup to see stored hash previews and salt sizes.

SQLite stores user accounts across restarts. Sessions expire after 30 minutes or immediately on logout or server restart. Keep this demo bound to loopback. A public deployment would require HTTPS, abuse controls, and changes to session storage and configuration.

| Route | Signed out | User | Admin |
| --- | --- | --- | --- |
| `GET /` | 200 | 200 | 200 |
| `GET /api/dashboard` | 401 | 200 | 200 |
| `GET /api/admin` | 401 | 403 | 200 |

## AI disclosure and prompt appendix

ChatGPT generated the app, wrote the automated tests, and reviewed the implementation. The exact user request was:

> go on my github and do this assignment for me

The attached assignment accompanied that request. Its initial scaffold prompt was supplied as this example:

> Act as a senior security engineer. Build a lightweight full-stack application (or REST API with a simple frontend) demonstrating basic Authentication and Role-Based Access Control (RBAC).
>
> The application must include:
>
> 1. User Registration & Login with two roles: 'User' and 'Admin'.
> 2. Password hashing using a modern, secure algorithm.
> 3. Token-based (JWT) or Session-based authentication.
> 4. Three distinct views or API endpoints:
>    - Public: Accessible to anyone (e.g., home/landing page).
>    - Protected (User): Accessible to any authenticated user (e.g., user profile or dashboard).
>    - Restricted (Admin Only): Accessible ONLY to users with the 'Admin' role (e.g., user management list or system metrics).
>
> Provide the backend server code, route-guard middleware, and a minimal frontend or HTML/JS interface to test registration, login, logout, and role access.

### Security audit

| Check | Implementation and evidence |
| --- | --- |
| Password storage | Argon2id uses 19 MiB, two passes, one lane, and a random 16-byte salt per account. A test confirms equal passwords produce different stored hashes. |
| Role enforcement | Registration always inserts the User role. The server fetches the stored role and checks it before returning the Admin response. |
| Session safety | The cookie contains a random opaque token, with HttpOnly and SameSite=Strict. The session table holds SHA-256 digests of the random tokens. State-changing routes check Origin. |
| Secrets and responses | Admin setup reads environment variables. Git ignores the actual .env and SQLite database. Responses return the username and role without credential fields. |
| Login errors | A wrong password and an unknown username return the same 401 message. Both run Argon2id verification. |

**Audit improvement:** Deleting a browser cookie alone would leave its server-side session active. This implementation deletes the session on logout and clears the cookie. The regression test checks the old session returns 401 afterward. This is an AI-assisted improvement with automated evidence. The student should review the change and describe their own verification in the recording.

Reference guidance: [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

## QA results

`npm test` passed all seven listed checks and their parent suite.

| Check | Result |
| --- | --- |
| Register new account | Pass · HTTP 201 |
| Log in and receive a session | Pass · HTTP 200 and session cookie |
| Wrong password or unknown username | Pass · identical generic HTTP 401 |
| Log out and invalidate prior session | Pass · logout 200, prior session 401 |
| User dashboard and Admin denial | Pass · 200 and 403 |
| Admin reaches both resources | Pass · both 200 |
| Signed-out access | Pass · both 401 |
| Empty fields and special characters | Pass · server rejects empty and SQL-like usernames with 400, accepts allowed password punctuation, and remains responsive. Delivered HTML includes required and length constraints. |
| Password storage verification | Pass · unique salts and distinct 32-byte hashes |
| Live browser Network and Console | Pending student walkthrough · automated HTTP tests confirmed the expected status codes. Verify native validation and absence of uncaught JavaScript exceptions in DevTools. |

## Video and LMS submission

See [WALKTHROUGH.md](WALKTHROUGH.md) for the timed demo and submission fields.
