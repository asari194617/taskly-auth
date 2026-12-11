#!/bin/sh
set -eu

sandbox=$(mktemp -d)
emulator_pid=
cleanup() {
  if [ -n "$emulator_pid" ]; then
    kill "$emulator_pid" 2>/dev/null || true
    wait "$emulator_pid" || true
  fi
  rm -rf -- "$sandbox"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

dpkg-deb -x /tmp/aws-emulator.deb "$sandbox"
emulator="$sandbox/opt/aws-emulator/bin/aws-emulator"
"$emulator" -v
HOME="$sandbox" "$emulator" -t off >"$sandbox/emulator.log" 2>&1 &
emulator_pid=$!

config="$sandbox/.aws/emulator/9297"
for attempt in $(seq 1 30); do
  if [ -s "$config/emulator_credentials" ] &&
     curl -fsS --max-time 2 --cacert "$config/ca.pem" https://127.0.0.1:9297/__admin/health >/dev/null 2>&1; then
    env -i PATH="$PATH" HOME="$sandbox" NODE_EXTRA_CA_CERTS="$config/ca.pem" \
      AWS_CONFIG_FILE="$config/config" AWS_SHARED_CREDENTIALS_FILE="$config/emulator_credentials" \
      AWS_EC2_METADATA_DISABLED=true node scripts/publish-qa.mjs
    exit
  fi
  kill -0 "$emulator_pid" 2>/dev/null || break
  sleep 1
done

cat "$sandbox/emulator.log" >&2
exit 1
