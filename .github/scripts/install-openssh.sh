#!/usr/bin/env bash
set -euo pipefail

# OpenSSH 10.6 is required for the final ssh-mldsa44-ed25519 key format.
# Pin the portable release and the SHA-256 published in the OpenSSH release notes.
version=10.6p2
sha256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
prefix="$RUNNER_TEMP/openssh-$version"
build_dir=$(mktemp -d "$RUNNER_TEMP/openssh-build.XXXXXX")
trap 'rm -rf "$build_dir"' EXIT

if ! dpkg-query -W -f='${db:Status-Status}\n' build-essential libssl-dev zlib1g-dev 2>/dev/null | \
    awk '$0 == "installed" { n++ } END { exit n != 3 }'; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends build-essential libssl-dev zlib1g-dev
fi

cd "$build_dir"
curl --fail --silent --show-error --location --retry 3 \
  "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$version.tar.gz" -o openssh.tar.gz
printf '%s  openssh.tar.gz\n' "$sha256" | sha256sum --check
tar -xzf openssh.tar.gz
cd "openssh-$version"
./configure --prefix="$prefix" --sysconfdir=/etc/ssh > configure.log 2>&1 || { tail -80 configure.log; exit 1; }
make -j"$(nproc)" ssh ssh-agent ssh-add ssh-keygen ssh-keyscan scp sftp > build.log 2>&1 || { tail -80 build.log; exit 1; }
install -d "$prefix/bin"
install -m 755 ssh ssh-agent ssh-add ssh-keygen ssh-keyscan scp sftp "$prefix/bin"
"$prefix/bin/ssh" -V
"$prefix/bin/ssh" -Q key | grep -Fx ssh-mldsa44-ed25519
printf '%s\n' "$prefix/bin" >> "$GITHUB_PATH"
