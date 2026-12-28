# আইন অন্বেশন (AIN ONWESHON)

আইন, গবেষণা ও মুক্তচিন্তার জন্য বাংলা-প্রথম ডিজিটাল প্রকাশনা প্ল্যাটফর্মের প্রথম পর্যায়ের foundation।

## Technology
- Go, Chi, Go HTML Templates, HTMX-ready structure, Alpine.js
- MongoDB official Go driver
- Docker Compose

## Prerequisites
- Go 1.23+
- MongoDB 7+ (or Docker)

## Local setup
1. Copy `.env.example` to `.env` and set values.
2. Start MongoDB.
3. Run `make run`.
4. Open `http://localhost:8080`.

Environment variables are listed in `.env.example`.

## Authentication setup
- The existing `users` and `sessions` collections are reused. Startup backfills missing normalized email values from existing user email addresses before creating the unique index; duplicate normalized addresses stop startup for manual resolution. Auth also initializes registration/email-change challenges, password reset tokens, OAuth states, hashed rate-limit buckets, and security-event indexes.
- Set a unique `SESSION_SECRET` (at least 32 characters) in production. Development generates a temporary key when it is blank.
- Configure SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`) for registration, email changes, password recovery, and security notifications. Port `587` uses STARTTLS; port `465` uses implicit TLS.
- Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URL`; register the exact callback URL in the Google OAuth client.
- The fixed security windows are 5 minutes for email verification, 1 hour for reset links, and 7 days for sessions. Configuration rejects different durations.
- Password reset and email-change updates use MongoDB transactions. Use a replica set (including a single-node replica set for local transaction testing); standalone MongoDB does not support these operations.
- Production startup requires MongoDB, SMTP, Google OAuth, HTTPS URLs, and the session secret. It will not start in demonstration mode when MongoDB or indexes are unavailable.

## Docker
```sh
make docker-up
make docker-down
```

## Commands
- `make run` — start locally
- `make build` — build all packages
- `make test` — run tests
- `make fmt` — format Go code

## Structure
The application follows a modular-monolith layout under `cmd/`, `internal/modules/`, `internal/platform/`, and `web/`. Public route handlers are organized in `internal/router`; MongoDB access is centralized in `internal/database`.

## Authentication capabilities
The Go auth module provides registration with one-time email verification, Google OIDC login/linking, password login and recovery, secure cookie sessions, profile/email management, password changes, session revocation, audit history, and super-administrator role/permission assignment APIs. Auth forms and notifications are Bengali-first. Email and Google flows remain unavailable until their external credentials are configured.

The public website and publishing foundation remain separate. Full editorial workflows, reviewer assignment, hosted profile-image uploads, and newsletter delivery are not part of this authentication implementation.
