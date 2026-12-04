flow_local_auth() {
  local email='smoke@example.test'
  local password='smoke passphrase "quoted"'
  local code

  expect 201 "$primary" register "$email" "$password"
  user_id=$(jq -er '.user_id | select(type == "string" and length > 0)' "$body") ||
    fail 'registration did not return a user ID'
  expect 409 "$primary" register "$email" "$password"
  expect 403 "$primary" authenticate "$email" "$password"
  assert_json 'unconfirmed sign-in returned the wrong error' '.error == "email_unconfirmed"'

  expect 202 "$primary" email-request "$email"
  code=$(python3 - "$work/primary.log" "$user_id" <<'PY'
import shlex
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

log, user_id = sys.argv[1:]
for line in reversed(Path(log).read_text().splitlines()):
    if "development confirmation email" not in line:
        continue
    for field in shlex.split(line):
        if field.startswith("link="):
            query = parse_qs(urlsplit(field.partition("=")[2]).query)
            if query.get("user_id") == [user_id] and len(query.get("code", [])) == 1:
                print(query["code"][0])
                sys.exit(0)
sys.exit(1)
PY
  ) || fail 'development email did not contain a confirmation code for the registered user'

  expect 200 "$primary" email-preview "$user_id" "$code"
  grep -q 'Confirm your email' "$body" || fail 'confirmation preview did not render the form'
  expect 403 "$primary" authenticate "$email" "$password"
  expect 200 "$primary" email-confirm "$user_id" "$code" form
  grep -q 'Email confirmed' "$body" || fail 'confirmation form did not confirm the email'
  expect 400 "$primary" email-confirm "$user_id" "$code"
  assert_json 'reusing the code returned the wrong error' '.error == "invalid_confirmation"'
  expect 401 "$primary" authenticate "$email" 'incorrect passphrase'

  expect 200 "$primary" authenticate "$email" "$password"
  access_token=$(jq -er '.access_token | select(type == "string" and length > 0)' "$body") ||
    fail 'sign-in did not return an access token'
  assert_json 'sign-in did not return Bearer token type' '.token_type == "Bearer"'
  expect 200 "$primary" token-verify
  assert_json 'JWT claims did not match the registered account' --arg id "$user_id" --arg issuer "$primary" \
    '.sub == $id and .iss == $issuer and .aud == "auth-smoke"'
  expect 200 "$primary" jwks
  assert_json 'JWKS did not contain an RSA public key' \
    'any(.keys[]; .kty == "RSA" and .alg == "RS256" and has("n") and has("e") and (has("d") | not))'
  printf 'PASS local auth: registration, email confirmation, sign-in, JWT and JWKS\n'
}
