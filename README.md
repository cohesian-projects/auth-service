# Auth Service

The runnable reference implementation for *Bookly Up · Second Edition · Auth*. It issues stable user IDs through local or federated sign-in and keeps profile reads separate from authoritative writes.

## Design

- `internal/logic/auth/iam` defines `IAM[T]` with `Execute(context.Context, *T) (Identity, error)` alongside its identity models and persistence/provider ports. Registration creates or resolves a user ID. Authentication proves an existing identity and returns its user ID. Local credentials and Google, Apple, and Facebook each provide typed strategies.
- `internal/logic/auth/token` defines separate issuer and verifier interfaces. The HTTP layer composes successful authentication with token issuance. JWTs use RS256, include a `kid`, and validate the issuer, audience, and expiry. The `sub` claim contains the local user ID. Tokens have no provider claims, email address, or roles.
- `internal/infra/sqlite` implements the persistence ports for users, optional local credentials, registered providers, provider identities, expiring challenges, and the profile read projection. Passwords use Argon2id with unique salts. Provider identities use the pair `(provider, subject)` even when two providers report the same email. A verified provider email can populate the user record without enabling local password sign-in. Local password sign-in requires `email_confirmed_at`.
- `internal/transport/httpapi` maps the IAM and Users error codes from `typy/errlay` to HTTP statuses and public error names. Protected handlers use `pkg/authhttp` to verify bearer tokens and pass verified claims through the request context.
- `internal/logic/auth/users` separates profile queries from commands and defines `ProfileReader` and `ProfileWriter` ports for profile reads and compare-and-set. Reads use a separate SQLite projection. Commands update the primary database. IAM credential checks, provider mappings, and confirmation codes use the primary so authentication sees the committed identity state.

## Run locally

Requires Go 1.26.11 or later and OpenSSL.

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing.pem
AUTH_DEV_MODE=true AUTH_SIGNING_KEY_FILE=signing.pem go run ./cmd/auth-service
```

The development server binds to `127.0.0.1:8080` and creates `auth.db` and `auth-profiles.db`. With no SMTP settings, it prints confirmation links to the terminal. Development mode requires loopback addresses.

### Local account example

```sh
curl -sS http://127.0.0.1:8080/v1/iam/local/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"lucas@example.com","password":"a long example passphrase"}'

curl -sS http://127.0.0.1:8080/v1/iam/email/confirmation \
  -H 'Content-Type: application/json' \
  -d '{"email":"lucas@example.com"}'
```

Open the link printed by the server and select **Confirm email**. The link contains the user ID and a random code. The database stores the code digest. Confirming consumes the code and sets the confirmation timestamp in a single transaction. Links expire after 30 minutes. A new request after the one-minute cooldown replaces the previous code.

```sh
curl -sS http://127.0.0.1:8080/v1/iam/local/authenticate \
  -H 'Content-Type: application/json' \
  -d '{"email":"lucas@example.com","password":"a long example passphrase"}'
```

## HTTP requests and smoke tests

Use [`io/request.sh`](io/README.md) to send a parameterized curl request. The [smoke flows](smoke-tests/README.md) compose those requests against isolated local instances.

```sh
./io/request.sh --help
./smoke-tests/run.sh
```

## Public HTTP endpoints

| Method and path | Input | Success |
| --- | --- | --- |
| `POST /v1/iam/local/register` | JSON `email`, `password` (at least 15 characters) | `201` with `user_id` |
| `POST /v1/iam/local/authenticate` | JSON `email`, `password` | `200` with `access_token` and `token_type` |
| `POST /v1/iam/email/confirmation` | JSON `email` | `202` for a valid email input |
| `GET /v1/iam/email/confirm` | Query `user_id`, `code` | Browser confirmation form |
| `POST /v1/iam/email/confirm` | JSON or form `user_id`, `code` | `204` for JSON, `200` for the browser form |
| `GET /v1/iam/{provider}/register/start` | Browser navigation | Redirect to provider |
| `GET /v1/iam/{provider}/authenticate/start` | Browser navigation | Redirect to provider |
| `GET /v1/iam/{provider}/callback` | Google or Facebook browser callback | `200` with `user_id` or access token, depending on operation |
| `POST /v1/iam/apple/callback` | Apple browser form post | `200` with `user_id` or access token, depending on operation |
| `GET /.well-known/jwks.json` | No input | Active and retained RSA public keys |

## Protected HTTP endpoints

Send `Authorization: Bearer <access_token>` on each request.

| Method and path | Behavior |
| --- | --- |
| `GET /v1/token/verify` | Returns the verified claims |
| `GET /v1/users/me` | Reads the caller's profile from the query database and returns its `ETag` |
| `PATCH /v1/users/me` | Updates the caller's display name on the primary. Send JSON such as `{"display_name":"Lucas"}` and the profile's ETag in `If-Match`. An empty display name clears it. |

The verified JWT subject selects the caller's profile. The write checks the expected version and updates the row in one SQL statement. An omitted `If-Match` returns `428 Precondition Required`. A version that no longer matches the primary returns `412 Precondition Failed`. Use one strong ETag returned by the API. A successful PATCH returns the committed profile and its new ETag, which may arrive before the read database catches up.

## Verify bearer tokens in another Go service

Configure the auth service's public origin and the audience your service accepts. The middleware fetches public keys from the configured origin, caches them for a minute, and refreshes on an unfamiliar key ID subject to a short retry interval. Each request verifies the JWT locally. If keys cannot be fetched when needed, verification fails closed. Each service still owns authorization for its own resources.

```go
import "github.com/cohesian-projects/auth-service/pkg/authhttp"

// issuer and audience come from the receiving service's configuration.
require, err := authhttp.New(issuer, audience)
if err != nil {
    return err
}
mux.Handle("GET /bookings", require(http.HandlerFunc(listBookings)))
```

Inside `listBookings`, use `authhttp.Claims(r.Context())` to get the verified JWT subject. Services running in the same trust boundary can use the same configured audience. A different audience requires a token issued for it.

## Run a separate profile reader

The primary projects committed profile changes in batches into `AUTH_PROFILE_DB_PATH`. The projection keeps a durable checkpoint in the same transaction as each batch. Reads may temporarily return an older profile or `404` for a new user. Credential hashes, provider subjects, and challenge data stay in the primary database.

With the primary running locally on port 8080, start a reader on the same host:

```sh
AUTH_MODE=reader AUTH_DEV_MODE=true AUTH_ADDR=127.0.0.1:8081 \
  AUTH_PUBLIC_URL=http://127.0.0.1:8080 AUTH_PROFILE_DB_PATH=auth-profiles.db \
  go run ./cmd/auth-service
```

Route profile reads to reader instances and profile writes to the primary. A reader opens the projection in SQLite read-only mode and verifies against the primary's JWKS. The SQLite deployment supports reader processes on the same host with access to the projection file and its SQLite sidecar files. Multi-host read replicas require separate replication infrastructure.

## Provider setup

Configure the exact callback URL of each provider using `AUTH_PUBLIC_URL` as its origin. Start registration and authentication with separate browser navigations. Registration is idempotent for a verified provider subject. The authentication operation requires an existing mapping. Callbacks return JSON on the auth origin. Booking clients that need to consume that result in a separate browser origin need their own session handoff.

| Provider | Environment variables |
| --- | --- |
| Google | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| Apple | `APPLE_CLIENT_ID` (Services ID), `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_KEY_FILE` (the Sign in with Apple `.p8` file). Apple requires an HTTPS hostname. |
| Facebook | `FACEBOOK_APP_ID`, `FACEBOOK_APP_SECRET`, `FACEBOOK_GRAPH_VERSION` (a supported version such as `v27.0`) |

OAuth flows expire after 10 minutes and bind callback state to the initiating browser. Google uses PKCE and a nonce. Apple uses a nonce and a signed client secret. Facebook inspects the exchanged token to confirm its app and user. Provider credentials stay on the server.

## Service configuration

| Variable | Purpose |
| --- | --- |
| `AUTH_PUBLIC_URL` | Public HTTPS origin and JWT issuer |
| `AUTH_ADDR` | HTTP listener. Defaults to `127.0.0.1:8080` |
| `AUTH_MODE` | Defaults to `primary`. Set to `reader` to serve only protected reads. |
| `AUTH_DB_PATH` | Primary SQLite database path. Defaults to `auth.db`. |
| `AUTH_PROFILE_DB_PATH` | SQLite profile projection path. Defaults to `auth-profiles.db`. |
| `AUTH_SIGNING_KEY_FILE` | Private RSA PEM of at least 2048 bits |
| `AUTH_VERIFY_KEYS_DIR` | Optional directory of additional RSA public keys in `*.pem` files |
| `AUTH_TOKEN_AUDIENCE` | Expected audience, for example `booking-api` |
| `AUTH_TOKEN_TTL` | JWT lifetime. Defaults to `15m` |
| `SMTP_ADDR`, `SMTP_FROM` | SMTP relay address and sender email. Delivery requires STARTTLS. |
| `SMTP_USER`, `SMTP_PASSWORD` | Optional SMTP credentials, configured together |

Run the HTTP listener behind an HTTPS reverse proxy outside development mode. Keep confirmation link queries and OAuth callback queries out of proxy logs. The service limits sensitive endpoints by peer IP, so a reverse proxy serving multiple users should also enforce per-client limits.

To rotate keys, first publish the next public key through `AUTH_VERIFY_KEYS_DIR`. After the JWKS cache can refresh, switch the signing key and keep the previous public key in the directory until tokens it signed expire.

Run `go test ./...` to verify local email confirmation, provider exchanges with mocked responses, JWT verification and key rotation, profile projection, and concurrent writes.

## License

The reference implementation is available under the [MIT License](LICENSE).
