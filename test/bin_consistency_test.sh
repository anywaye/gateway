#!/usr/bin/env bash
# Lightweight bin/ consistency check. Never builds, pushes or commits.
set -eo pipefail
cd "$(dirname "$0")/.."

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok() { printf 'ok: %s\n' "$*"; }

bash -n bin/publish || fail 'bin/publish syntax'
[ ! -f bin/deploy ] || bash -n bin/deploy || fail 'bin/deploy syntax'
ok 'bash -n on modified scripts'

# Some repos have no in-tree chart (kit); give the dry-run a throwaway one,
# but only where bin/publish actually accepts --chart-dir.
ARGS=()
if grep -q -- '--chart-dir' bin/publish && [ ! -f chart/Chart.yaml ]; then
  tmpchart="$(mktemp -d)"
  printf 'apiVersion: v2\nname: %s\nversion: 0.1.0\nappVersion: 0.1.0\n' "$(basename "$PWD")" > "$tmpchart/Chart.yaml"
  printf '{}\n' > "$tmpchart/values.yaml"
  ARGS+=(--chart-dir "$tmpchart")
fi
if grep -q '^IMAGES=0' bin/publish; then ARGS+=(--images); fi
PF=""
if grep -q -- '--platforms)' bin/publish; then PF=--platforms
elif grep -q -- '--platform)' bin/publish; then PF=--platform; fi

# 1. The safe default is linux/amd64.
out="$(./bin/publish --dry-run "${ARGS[@]}" 2>&1)" || fail "default dry-run failed: $out"
printf '%s\n' "$out" | grep -q -- '--platform linux/amd64' || fail 'default dry-run did not select linux/amd64'
ok 'publish --dry-run defaults to linux/amd64'

# 2. The local opt-out keeps the host arch (no linux/amd64 platform passed).
out="$(./bin/publish --dry-run --host-arch "${ARGS[@]}" 2>&1)" || fail "host-arch dry-run failed: $out"
printf '%s\n' "$out" | grep -Eqi 'host[- ]arch' || fail 'host-arch opt-out not reported'
if printf '%s\n' "$out" | grep -q -- '--platform linux/amd64'; then
  fail 'host-arch run still selected linux/amd64'
fi
ok 'publish --dry-run --host-arch keeps host arch'

# 3. An explicit list without linux/amd64 is refused.
if [ -n "$PF" ]; then
  if ./bin/publish --dry-run "$PF" linux/arm64 "${ARGS[@]}" >/dev/null 2>&1; then
    fail "$PF linux/arm64 was accepted"
  fi
  ok "publish refuses $PF linux/arm64"
fi

# 4. The portable in-place manifest edit works on this host (BSD sed here;
#    the GNU branch is the same helper with a different sed -i spelling).
if [ -f bin/deploy ] && grep -q '^sed_inplace() {' bin/deploy; then
  eval "$(awk '/^sed_inplace\(\) \{/,/^\}/' bin/deploy)"
  tmp="$(mktemp)"
  printf '  targetRevision: old\n' > "$tmp"
  sed_inplace 's/targetRevision:.*/targetRevision: new/' "$tmp"
  grep -q 'targetRevision: new' "$tmp" || fail 'portable sed did not edit the manifest'
  rm -f "$tmp"
  ok 'portable sed_inplace edits a manifest on this host'
fi

# 5. GHCR auth is delegated to the one shared helper; no PAT login guidance.
grep -q 'ghcr-login' bin/publish || fail 'publish does not call the shared ghcr-login helper'
if grep -q 'echo "$GH_TOKEN" | docker login\|echo "$GH_TOKEN" | helm registry login' bin/publish; then
  fail 'publish still documents PAT-based docker/helm login'
fi
ok 'publish delegates GHCR auth to the shared ghcr-login helper'