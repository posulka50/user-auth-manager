# User Auth Manager

JWT-based authentication and user management service. Handles registration, login, token refresh, and logout via HTTP API, with role-based access control and refresh token storage in PostgreSQL.

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Go 1.23 |
| HTTP Framework | Gin 1.9 |
| Database | PostgreSQL 16 + pgx/v5 |
| Auth | JWT (golang-jwt/jwt v5) |
| Containerization | Docker (multi-stage Alpine build) |

---

## Architecture

```
HTTP Client → [API Server]
                ├── POST /api/auth/register   → hash password → store user
                ├── POST /api/auth/login      → verify password → issue access + refresh token
                ├── POST /api/auth/refresh    → validate refresh token → issue new pair
                ├── POST /api/auth/logout     → revoke refresh token
                ├── GET  /api/users/me        → return current user (JWT required)
                └── GET  /api/admin/users     → list all users (admin role required)
```

### Database schema

| Table | Purpose |
|---|---|
| `users` | Stores user credentials, role, timestamps |
| `refresh_tokens` | Tracks issued refresh tokens with expiry and revocation flag |

---

## Running

### Option A — Local (recommended for development)

Requires Go 1.23+ and Docker (for PostgreSQL).

```bash
# 1. Start infrastructure
docker-compose up postgres -d

# 2. Copy and configure environment
cp .env.example .env
# edit .env — set JWT_SECRET

# 3. Apply database migration
psql $DATABASE_URL -f migrations/001_init.sql

# 4. Run the server
go run ./cmd/server
```

API: `http://localhost:8080`

---

### Option B — Full Docker Compose

```bash
cp .env.example .env
# edit .env — set JWT_SECRET

docker-compose up --build
```

All services (postgres, server) start automatically. Database migrations are applied on first PostgreSQL start.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | HTTP server port |
| `DATABASE_URL` | `postgres://auth:auth@localhost:5432/auth?sslmode=disable` | PostgreSQL connection string |
| `JWT_SECRET` | `change-me-in-production` | Secret key for signing JWTs |
| `ACCESS_TOKEN_TTL` | `15m` | Access token lifetime |
| `REFRESH_TOKEN_TTL` | `168h` | Refresh token lifetime (7 days) |

Copy `.env.example` → `.env` and set a strong `JWT_SECRET` before running.

---

## API Reference

### POST /api/auth/register

```json
{
  "email": "user@example.com",
  "password": "secret123"
}
```

**Response `201 Created`:**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "role": "user",
  "created_at": "2024-01-15T10:00:00Z"
}
```

---

### POST /api/auth/login

```json
{
  "email": "user@example.com",
  "password": "secret123"
}
```

**Response `200 OK`:**
```json
{
  "access_token": "<jwt>",
  "refresh_token": "<uuid>"
}
```

---

### POST /api/auth/refresh

```json
{
  "refresh_token": "<uuid>"
}
```

**Response `200 OK`:** same as login.

---

### POST /api/auth/logout

Requires `Authorization: Bearer <access_token>`.

```json
{
  "refresh_token": "<uuid>"
}
```

**Response `200 OK`:**
```json
{ "message": "logged out" }
```

---

### GET /api/users/me

Requires `Authorization: Bearer <access_token>`.

**Response `200 OK`:** user object.

---

### GET /api/admin/users

Requires `Authorization: Bearer <access_token>` with `role: admin`.

**Response `200 OK`:** array of user objects.

---

### GET /health

```bash
curl http://localhost:8080/health
# {"status":"ok"}
```

---

## Other Commands

```bash
# Build binary
go build -o bin/server ./cmd/server

# Run tests
go test ./...
```
