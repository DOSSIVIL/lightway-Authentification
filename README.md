# LightWay Authentication

Spring Boot is the identity/authentication service. It verifies passwords,
handles Google sign-in and password resets, and issues the access JWT consumed
by the Angular admin and the NestJS users API.

## Request flow

```text
Angular admin (/api/*)
        |
        v
NestJS API Gateway (:3000)
    |                       |
    | /auth/*, /oauth2/*    | /users/*, /roles/*, /profile/*, /mail/*
    v                       v
Spring Authentication     NestJS Users API
(:8081/api)                (:3001)
    |                       |
    +------ shared PostgreSQL database ------+
```

Spring owns credential verification, password changes, password reset and
Google OAuth. NestJS continues to own user/role administration and validates
Spring's JWT before serving protected endpoints. The Nest auth module contains
only JWT verification and bootstrap-admin provisioning; it no longer exposes
login, password-change or reset endpoints.

Both backend services must use the **same private `JWT_SECRET`**. Spring issues
15-minute Bearer tokens with `sub` set to the user UUID and the `email` and
`mustChangePassword` claims expected by Nest. It also includes the user's
currently active role codes and permission codes for Angular's access-aware
navigation; Nest independently checks permissions against PostgreSQL for every
protected request. The Angular app stores the token for the current browser
session and sends it through the API gateway.

## Google OAuth

The OAuth client secret must exist only in the ignored `.env` file or the
deployment secret store; never commit it or put it in Angular. Set:

```dotenv
GOOGLE_CLIENT_ID=your-public-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-private-client-secret
GOOGLE_REDIRECT_URI=http://localhost:3000/auth/google/callback
FRONTEND_URL=http://localhost:4200
```

In Google Cloud Console, allow the redirect URI exactly as configured above.
The Angular button opens the gateway's `/oauth2/authorization/google` route.
After Google verifies the identity, Spring accepts only verified email
addresses already associated with an active LightWay account. It redirects
back with a random one-time code (not a JWT); Angular exchanges that code
server-to-server for the same Bearer response as password login. Codes expire
after 60 seconds and may be used once. They are held in memory, so run one
authentication-service instance unless this store is moved to shared storage.
Accounts still requiring their initial temporary-password change must first
complete that change with password login before Google sign-in is enabled.

The client ID is public by design. If a client secret has been exposed, revoke
it in Google Cloud Console and generate a replacement before enabling OAuth.
After a successful Google login, Spring stores Google's HTTPS profile-picture
URL on the user record. The application uses that URL directly; it does not
download or host the image. Accounts without a Google image continue to use
their initials.

## Configuration and local startup

1. Copy `.env.example` to `.env`; provide database values, the shared JWT
   secret, Google client secret and SMTP app password. Keep `.env` untracked.
   Set `COOKIE_SECURE=true` when serving over HTTPS in production.
2. Start PostgreSQL locally and ensure it uses the same database/schema as
   Nest. The Spring Boot Docker Compose integration is disabled for local runs.
   The auth service uses `ddl-auto=validate` and does not create or migrate
   user tables.
3. From this directory, start Spring:

   ```sh
   ./mvnw spring-boot:run
   ```

4. From `lightway-backend`, start the Nest users API and API gateway. The
   gateway defaults to forwarding auth to `http://localhost:8081/api`; set
   `AUTH_SERVICE_URL` if the address differs. Set the same `JWT_SECRET` for
   both backend processes.
5. From `lightway-admin`, start Angular with its existing proxy config. The
   browser uses `/api`; the proxy sends requests to the Nest gateway on port
   3000.

The backend Docker Compose file also builds this service from the sibling
`lightway-Authentification` directory and routes auth traffic to it.

## Auth API (through the gateway)

| Method | Path | Access | Purpose |
| ------ | ---- | ------ | ------- |
| `POST` | `/auth/login` | Public | Verify email/password and issue a 15-minute JWT |
| `POST` | `/auth/change-password` | Bearer token | Change password and return a replacement JWT |
| `GET` | `/oauth2/authorization/google` | Public browser redirect | Start Google OAuth |
| `POST` | `/auth/google/exchange` | Public, one-time code | Exchange OAuth code for a JWT |
| `POST` | `/auth/password-reset` | Public | Request reset email without disclosing account existence |
| `POST` | `/auth/password-reset/confirm` | Public, one-time token | Set a new password |

Password reset email requires `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_HOST`,
`MAIL_PORT` and `MAIL_FROM`. For Gmail, use a Google App Password, not the
Google OAuth client secret.

## Validation

```sh
./mvnw test
./mvnw -DskipTests package
```
