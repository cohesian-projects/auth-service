# Smoke tests

Run from the repository root with Go 1.26.11+, Bash, curl, jq, OpenSSL, and Python 3.8+.

```sh
./smoke-tests/run.sh               # All local HTTP flows
./smoke-tests/run.sh local-auth    # Registration through JWT verification
./smoke-tests/run.sh profile-cas   # Local auth, then the primary/reader flow
```

The runner builds the service, selects loopback ports, and starts isolated instances with a temporary RSA key and SQLite databases. The local mail adapter prints the confirmation link, which the test reads to complete the flow. The runner stops its processes and removes temporary files after each run.

| Flow | Coverage |
| --- | --- |
| [Local auth](flows/local-auth.sh) | Register, duplicate registration, blocked sign-in before confirmation, confirmation form, single-use code, password match, JWT verification and JWKS |
| [Profile CAS](flows/profile-cas.sh) | Verify the primary token on the reader, obtain an ETag, update the primary, reject a stale version and a reader write, then wait for the updated read projection |

The flow functions share HTTP assertions in `lib.sh`. Add one function per scenario under `flows/` and call it from `run.sh` after its prerequisites. Requests live in [`io/`](../io/README.md).

For Google, Apple, and Facebook, `go test ./infrastructure/oauth ./internal/transport/httpapi` covers provider adapters and browser-flow logic with mocks. [Live provider consent](../io/README.md#oauth-requests) uses a configured service and browser.
