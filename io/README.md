# HTTP requests

`request.sh` maps named operations to `curl` requests. It takes endpoint parameters as arguments and passes options after `--` to curl. It uses Bash, curl, and jq.

```sh
./io/request.sh --help
./io/request.sh register dev@example.test 'a long development passphrase'
./io/request.sh email-request dev@example.test
./io/request.sh email-preview "$USER_ID" "$CODE"
./io/request.sh email-confirm "$USER_ID" "$CODE"
```

For local development, copy `USER_ID` and `CODE` from the email confirmation URL printed by the service. Add `form` to `email-confirm` to submit the same encoding as the browser form.

```sh
ACCESS_TOKEN=$(./io/request.sh authenticate dev@example.test 'a long development passphrase' | jq -er .access_token)
AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh token-verify
AUTH_BASE_URL=http://127.0.0.1:8081 AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" \
  ./io/request.sh profile-read -- --include
AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh profile-update 'Lucas' "$ETAG"
```

Use the exact ETag returned by the profile read, including the quotation marks. Send updates to the primary. `AUTH_BASE_URL` defaults to `http://127.0.0.1:8080`. Use the reader address above if you started a separate reader.

The public `jwks` request prints the signing key set. By default, HTTP errors are available for inspection as curl responses. Add options such as `--include`, `--write-out`, or `--fail-with-body` after `--`.

## OAuth requests

```sh
./io/request.sh provider-start google register -- --include
./io/request.sh provider-callback google "$STATE" "$CODE" -- --cookie "$COOKIE_JAR"
```

`provider-start` accepts `register` or `authenticate`. The callback request needs the state, authorization code, and cookie from the same browser flow. The script uses a query callback for Google and Facebook and a form POST for Apple.

For a live end-to-end provider check, configure the provider and open `/v1/iam/<provider>/register/start` in a browser. Complete consent in that browser, then use `/v1/iam/<provider>/authenticate/start` in the same way. The registration callback returns the local user ID. The sign-in callback returns an access token, which you can check with `token-verify`.

[Run the automated local flows](../smoke-tests/README.md)
