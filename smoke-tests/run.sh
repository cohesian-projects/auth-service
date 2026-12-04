#!/usr/bin/env bash
set -euo pipefail

case ${1:-all} in
  all|local-auth|profile-cas) flow=${1:-all} ;;
  -h|--help) printf 'Usage: smoke-tests/run.sh [all|local-auth|profile-cas]\n'; exit 0 ;;
  *) printf 'Usage: smoke-tests/run.sh [all|local-auth|profile-cas]\n' >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  printf 'Usage: smoke-tests/run.sh [all|local-auth|profile-cas]\n' >&2
  exit 2
fi

suite=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$suite/.." && pwd)
io="$root/io/request.sh"
source "$suite/lib.sh"
source "$suite/flows/local-auth.sh"
source "$suite/flows/profile-cas.sh"

for dependency in go openssl curl jq python3; do
  command -v "$dependency" >/dev/null || fail "missing dependency: $dependency"
done

work=$(mktemp -d)
body="$work/response.body"
headers="$work/response.headers"
primary_pid=
reader_pid=
cleanup() {
  if [[ -n $reader_pid ]]; then
    kill "$reader_pid" 2>/dev/null || true
    wait "$reader_pid" 2>/dev/null || true
  fi
  if [[ -n $primary_pid ]]; then
    kill "$primary_pid" 2>/dev/null || true
    wait "$primary_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'Building auth-service for local smoke tests\n'
(cd "$root" && go build -buildvcs=false -o "$work/auth-service" ./cmd/auth-service)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/signing.pem" 2>/dev/null

ports=$(python3 - <<'PY'
import socket

with socket.socket() as primary, socket.socket() as reader:
    primary.bind(("127.0.0.1", 0))
    reader.bind(("127.0.0.1", 0))
    print(primary.getsockname()[1], reader.getsockname()[1])
PY
)
read -r primary_port reader_port <<< "$ports"
primary="http://127.0.0.1:$primary_port"
reader="http://127.0.0.1:$reader_port"

# Start only with test configuration, without inherited SMTP, providers, or proxy settings.
env -i AUTH_MODE=primary AUTH_DEV_MODE=true AUTH_ADDR="127.0.0.1:$primary_port" \
  AUTH_PUBLIC_URL="$primary" AUTH_TOKEN_AUDIENCE=auth-smoke AUTH_SIGNING_KEY_FILE="$work/signing.pem" \
  AUTH_DB_PATH="$work/primary.db" AUTH_PROFILE_DB_PATH="$work/profiles.db" \
  "$work/auth-service" >"$work/primary.log" 2>&1 &
primary_pid=$!
wait_ready "$primary" jwks 200 "$primary_pid"

flow_local_auth

if [[ $flow != local-auth ]]; then
  env -i AUTH_MODE=reader AUTH_DEV_MODE=true AUTH_ADDR="127.0.0.1:$reader_port" \
    AUTH_PUBLIC_URL="$primary" AUTH_TOKEN_AUDIENCE=auth-smoke AUTH_PROFILE_DB_PATH="$work/profiles.db" \
    "$work/auth-service" >"$work/reader.log" 2>&1 &
  reader_pid=$!
  wait_ready "$reader" profile-read 401 "$reader_pid"
  flow_profile_cas
fi
