#!/usr/bin/env bash
set -euo pipefail

DOCKER=${DOCKER:-docker}
image=${IMAGE:-sig0lease:dev}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "testing $image"

user=$("$DOCKER" image inspect --format '{{.Config.User}}' "$image")
[[ $user == 65532:65532 ]] || fail "image user is '$user', want 65532:65532"

labels=$("$DOCKER" image inspect --format '{{json .Config.Labels}}' "$image")
for key in title description licenses url source version revision; do
  jq -e --arg k "org.opencontainers.image.$key" '.[$k] // "" | length > 0' <<<"$labels" >/dev/null \
    || fail "missing label org.opencontainers.image.$key"
done

entrypoint=$("$DOCKER" image inspect --format '{{json .Config.Entrypoint}}' "$image")
[[ $entrypoint == '["/usr/bin/sig0lease"]' ]] || fail "unexpected entrypoint $entrypoint"

if "$DOCKER" run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "image has a shell"
fi

id=$("$DOCKER" create "$image")
tmp=$(mktemp -d)
trap '"$DOCKER" rm -f "$id" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

for cmd in sig0lease sig0lease-client sig0lease-srp-client sig0lease-agent; do
  "$DOCKER" cp "$id:/usr/bin/$cmd" "$tmp/$cmd"
  [[ -x $tmp/$cmd ]] || fail "$cmd is not executable"
done

"$DOCKER" cp "$id:/usr/share/doc/sig0lease/config.example.yaml" "$tmp/config.example.yaml"
[[ -s $tmp/config.example.yaml ]] || fail "example configuration missing"

"$DOCKER" cp "$id:/usr/share/licenses/sig0lease" "$tmp/licenses"
grep -q "GNU AFFERO GENERAL PUBLIC LICENSE" "$tmp/licenses/LICENSE" || fail "AGPL license text missing"
grep -q "sig0namectl" "$tmp/licenses/README.md" || fail "README with attribution missing"
[[ -s $tmp/licenses/third_party/go/LICENSE ]] || fail "Go license missing"
grep -q "^codeberg.org/miekg/dns " "$tmp/licenses/third_party/MODULES" || fail "MODULES is incomplete"
while read -r path _; do
  [[ $path == go ]] && continue
  compgen -G "$tmp/licenses/third_party/$path/*" >/dev/null || fail "no license for $path"
done < "$tmp/licenses/third_party/MODULES"

"$DOCKER" export "$id" | tar --numeric-owner -tvf - >"$tmp/files"
grep -qE '^drwxr-x--- +65532/65532 .* var/lib/sig0lease/data/$' "$tmp/files" \
  || fail "data directory is not owned by 65532 with mode 0750"

rc=0
out=$("$DOCKER" run --rm "$image" --bogus 2>&1) || rc=$?
[[ $rc == 2 ]] || fail "--bogus exited $rc, want 2"
grep -q "Usage:" <<<"$out" || fail "--bogus printed no usage"

rc=0
out=$("$DOCKER" run --rm --read-only --cap-drop ALL --security-opt no-new-privileges "$image" 2>&1) || rc=$?
[[ $rc != 0 ]] || fail "started without a config file"
grep -qi "config.yaml" <<<"$out" || fail "expected an error naming config.yaml, got: $out"

echo "PASS"
