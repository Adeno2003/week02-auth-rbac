# Week 02 video walkthrough

Record your screen and webcam together. Target 6 minutes and 30 seconds. Run the app locally and keep your .env and real credentials off camera.

| Time | Show | What to explain |
| --- | --- | --- |
| 0:00–1:30 | README prompt and audit, then logout logic in server.mjs | Authentication checks identity. Authorization checks permissions. The server removes the session on logout, so a previously issued session no longer grants access. |
| 1:30–3:30 | Create a User account, log in, open User dashboard, log out, and log in as Admin. Open both dashboards with the Admin account. | The same dashboard accepts both roles. The Admin dashboard checks the role on the server. |
| 3:30–5:30 | Open DevTools Network and Console. Log out and click User dashboard for 401. Log in as User and click Admin dashboard for 403. Show a bad-password 401, a valid dashboard 200, and the browser blocking a blank form. In another terminal, run npm run inspect. | The status codes show what the backend enforced. SQLite shows salt size and a hash preview. Expected failed HTTP requests may appear in red in Console. Look for uncaught JavaScript exceptions separately. |
| 5:30–6:30 | Return to your face and the README QA summary. | AI sped up scaffolding. Checking session invalidation, stored hashes, and the backend role boundary provided evidence that the controls work. |

## Paste into the LMS after publishing and recording

### Week 02 Hands-On Assignment Submission

- **Live Demo URL** — N/A - Local Server/CLI
- **GitHub Repository** — https://github.com/Adeno2003/week02-auth-rbac
- **Video Demonstration** — [Paste unlisted or public video link]

#### Video Timestamps

- 0:00 — Architecture Overview & AI Security Audit
- 1:30 — Live Functionality Demo (AuthN & RBAC)
- 3:30 — QA Testing Guide: Negative Cases & DevTools Inspection
- 5:30 — Conclusion & Lessons Learned
