flow_profile_cas() {
  local display_name='Smoke "profile"'
  local original_etag updated_etag version
  local attempt

  expect 200 "$reader" token-verify
  assert_json 'reader rejected the primary identity' --arg id "$user_id" '.sub == $id'

  # Wait for the confirmation write as well as the initial user row to reach R.
  for ((attempt=0; attempt<60; attempt++)); do
    request "$reader" profile-read
    case $status in
      200)
        if jq -e --arg id "$user_id" '.user_id == $id and .email_confirmed_at != null' "$body" >/dev/null; then
          break
        fi
        ;;
      404) ;;
      *) fail "reader returned HTTP $status while waiting for the profile" ;;
    esac
    sleep 0.1
  done
  ((attempt < 60)) || fail 'confirmed profile never reached the reader'
  original_etag=$(header_value ETag)
  [[ -n $original_etag ]] || fail 'profile read did not return an ETag'
  version=$(jq -er '.version | select(type == "number" and . >= 1)' "$body") ||
    fail 'profile read did not return a version'

  expect 428 "$primary" profile-update "$display_name"
  assert_json 'missing ETag returned the wrong error' '.error == "profile_version_required"'
  expect 200 "$primary" profile-update "$display_name" "$original_etag"
  assert_json 'successful write did not advance the profile version' --arg name "$display_name" \
    --argjson previous "$version" '.display_name == $name and .version == ($previous + 1)'
  updated_etag=$(header_value ETag)
  [[ -n $updated_etag && $updated_etag != "$original_etag" ]] || fail 'write did not return a new ETag'

  expect 412 "$primary" profile-update 'Stale edit' "$original_etag"
  assert_json 'stale ETag returned the wrong error' '.error == "profile_version_mismatch"'
  expect 405 "$reader" profile-update 'Reader edit' "$updated_etag"

  for ((attempt=0; attempt<60; attempt++)); do
    expect 200 "$reader" profile-read
    if [[ $(header_value ETag) == "$updated_etag" ]]; then
      assert_json 'reader did not show the committed display name' --arg name "$display_name" '.display_name == $name'
      printf 'PASS profile CAS: remote verification, conditional write, stale rejection and reader catch-up\n'
      return 0
    fi
    sleep 0.1
  done
  fail 'profile update never reached the reader'
}
