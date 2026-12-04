# Helpers for live HTTP flows. Each request captures the status, headers, and body.

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

request() {
  local origin=$1
  shift
  status=$(AUTH_BASE_URL="$origin" AUTH_ACCESS_TOKEN="${access_token:-}" "$io" "$@" -- \
    --connect-timeout 2 --max-time 5 --noproxy '*' \
    --dump-header "$headers" --output "$body" --write-out '%{http_code}') ||
    fail "curl could not complete $1"
}

expect() {
  local wanted=$1 origin=$2
  shift 2
  request "$origin" "$@"
  [[ $status == "$wanted" ]] || fail "$1 returned HTTP $status, expected $wanted"
}

assert_json() {
  local message=$1
  shift
  jq -e "$@" "$body" >/dev/null || fail "$message"
}

header_value() {
  awk -v name="$1" '
    { sub(/\r$/, "") }
    tolower($0) ~ ("^" tolower(name) ":") {
      sub(/^[^:]+:[ \t]*/, "")
      value = $0
    }
    END { if (value != "") print value }
  ' "$headers"
}

wait_ready() {
  local origin=$1 operation=$2 expected=$3 pid=$4
  local attempt code
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$pid" 2>/dev/null || fail "$operation server stopped during startup"
    code=$(AUTH_BASE_URL="$origin" AUTH_ACCESS_TOKEN='' "$io" "$operation" -- \
      --noproxy '*' --connect-timeout 1 --max-time 1 --output /dev/null --write-out '%{http_code}' 2>/dev/null) || code=''
    if [[ $code == "$expected" ]]; then
      return 0
    fi
    sleep 0.1
  done
  fail "$operation server did not become ready"
}
