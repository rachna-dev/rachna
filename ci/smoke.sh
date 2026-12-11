#!/usr/bin/env bash
# The USER journey, against a real machine: boots VMs through the actual CLI
# and asserts on what a user would see. Runs on macOS (VZ) and Linux
# (Cloud Hypervisor). The CI-level journey that needs no hypervisor lives in
# tests/smoke_user_journey.rs.
#
# Usage:   ci/smoke.sh            # full journey (needs the guest image installed)
# Env:     RACHNA_BIN   binary to test   (default: target/debug/rachna)
#          SMOKE_DIR   scratch dir     (default: mktemp -d)
#
# Every step prints PASS/FAIL; the script exits non-zero on the first FAIL.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
RACHNA_BIN="${RACHNA_BIN:-$HERE/target/debug/rachna}"
SMOKE_DIR="${SMOKE_DIR:-$(mktemp -d /tmp/rachna-smoke.XXXXXX)}"
REAL_HOME="$HOME"
export HOME="$SMOKE_DIR/home"
mkdir -p "$HOME"

# ALWAYS CLEAN UP. A failed step used to leave the VM running and ~26 GB of
# scratch in /tmp (which then filled the disk and broke the NEXT run's state
# disk with EIO — measured on minipc). So on any exit: stop every project the
# run started, and remove the scratch dir unless SMOKE_KEEP=1. The guest image
# is a symlink into the real HOME; rm never follows it.
cleanup() {
  local rc=$?
  for d in "$SMOKE_DIR"/my-app "$SMOKE_DIR"/gw-app "$SMOKE_DIR"/tpl-app "$SMOKE_DIR"/never-booted; do
    if [ -d "$d" ]; then
      (cd "$d" && timeout 60 "$RACHNA_BIN" stop >/dev/null 2>&1) || true
    fi
  done
  if [ "$rc" -eq 0 ] || [ "${SMOKE_KEEP:-0}" != "1" ]; then
    rm -rf "$SMOKE_DIR"
  else
    printf 'scratch kept for debugging: %s\n' "$SMOKE_DIR" >&2
  fi
}
trap cleanup EXIT
# The smoke run uses a fresh HOME so it cannot see (or damage) real state —
# except the guest image, which is a shared, immutable, checksum-verified
# download: link it in rather than re-downloading 700 MB per run.
if [ -d "$REAL_HOME/.rachna/guests" ]; then
  mkdir -p "$HOME/.rachna"
  ln -s "$REAL_HOME/.rachna/guests" "$HOME/.rachna/guests"
fi


# start holds the supervisor process (that is the design: the VM outlives the
# terminal only via SIGHUP handling, but the CLI process itself parks in its
# hold loop), so run it backgrounded and poll its output for the ready marker.
start_and_wait() { # start_and_wait <outfile> <timeout-s>
  nohup "$RACHNA_BIN" start </dev/null >"$1" 2>&1 &
  local _
  for _ in $(seq 1 "$2"); do
    sleep 1
    if grep -qE "^started|already running" "$1" 2>/dev/null; then
      # "started" means the console marker appeared; the agent channel can
      # lag it slightly, so also wait for agent.ready before the first exec —
      # otherwise the first exec after start can race the vsock connect.
      for _ in $(seq 1 30); do
        ls "$HOME"/.rachna/projects/*/run/agent.ready >/dev/null 2>&1 && return 0
        sleep 1
      done
      return 0
    fi
    grep -q "did not start\|refus\|cannot" "$1" 2>/dev/null && return 1
  done
  return 1
}

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
check() { # check <description> <expected-substring> <actual>
  case "$3" in *"$2"*) printf 'PASS: %s\n' "$1" ;; *) fail "$1 — wanted '$2' in: $3" ;; esac
}

step "init a fresh project (default template)"
PROJ="$SMOKE_DIR/my-app"; mkdir -p "$PROJ"; cd "$PROJ"
out="$("$RACHNA_BIN" init 2>&1)" || fail "init: $out"
check "init writes rachna.nix and says so" "wrote" "$out"
check "init says what to do next" "rachna start" "$out"
test -f rachna.nix || fail "rachna.nix missing"

step "init --template node-postgres writes the whole example"
TPL="$SMOKE_DIR/tpl-app"; mkdir -p "$TPL"; (cd "$TPL" && "$RACHNA_BIN" init --template node-postgres >/dev/null 2>&1)
for f in rachna.nix server.js start.sh README.md; do
  test -f "$TPL/$f" || fail "template did not write $f"
done
printf 'PASS: template wrote rachna.nix server.js start.sh README.md\n'

step "init refuses to clobber an existing rachna.nix"
out="$("$RACHNA_BIN" init 2>&1)" && fail "second init should refuse: $out"
check "refusal names the existing file" "already exists" "$out"

step "exec/run with nothing running refuse with exit 77 and a hint"
"$RACHNA_BIN" exec "echo hi" >/dev/null 2>"$SMOKE_DIR/err" && fail "exec should refuse" || true
grep -q "rachna start" "$SMOKE_DIR/err" || fail "exec refusal lacks hint: $(cat "$SMOKE_DIR/err")"
# shellcheck disable=SC2016 # the backticks are literal output, not command substitution
printf 'PASS: exec refuses with `rachna start first`\n'

step "status / snapshots on a fresh home"
out="$("$RACHNA_BIN" status 2>&1)"; check "status shows stopped" "stopped" "$out"
out="$("$RACHNA_BIN" status --all 2>&1)"; check "status --all works" "nothing is running" "$out"
"$RACHNA_BIN" snapshots >/dev/null 2>&1 || fail "snapshots failed"
printf 'PASS: snapshots exits 0 when empty\n'

step "start the VM (tier = none — works unprivileged everywhere)"
cat > rachna.nix <<'EOF'
{ tier = "none"; profile = "development"; }
EOF
# Not in $( ): start spawns a detached supervisor and returns at the ready
# marker, but capturing via substitution can wait on the supervisor's pipes.
start_and_wait "$SMOKE_DIR/start.out" 240 || fail "start failed: $(cat "$SMOKE_DIR/start.out")"
check "start reports started" "started" "$(cat "$SMOKE_DIR/start.out")"

step "exec runs INSIDE the guest and streams output"
out="$(timeout 120 "$RACHNA_BIN" exec "uname -s; uname -m" 2>&1)" || fail "exec failed: $out"
check "guest is Linux" "Linux" "$out"
printf 'PASS: exec output: %s\n' "$(echo "$out" | tr '\n' ' ')"

step "logs shows the console of the booted VM"
out="$(timeout 30 "$RACHNA_BIN" logs 2>&1)" || fail "logs failed: $out"
check "logs contains the boot marker" "RACHNA-" "$out"
# ...and before any boot, logs refuses with a hint instead of printing nothing
mkdir -p "$SMOKE_DIR/never-booted" && cd "$SMOKE_DIR/never-booted" && "$RACHNA_BIN" init >/dev/null 2>&1
out="$(timeout 30 "$RACHNA_BIN" logs 2>&1)" && fail "logs should refuse when nothing booted: $out"
check "logs before boot says why" "no console log yet" "$out"
cd "$SMOKE_DIR/my-app"

step "a second start attaches to the same VM"
start_and_wait "$SMOKE_DIR/start2.out" 60 || true
check "second start says already running" "already running" "$(cat "$SMOKE_DIR/start2.out")"

step "status shows the running project and its grants"
out="$(timeout 30 "$RACHNA_BIN" status 2>&1)"; check "status shows running" "running" "$out"
out="$(timeout 30 "$RACHNA_BIN" status --all 2>&1)"; check "status --all lists the project" "my-app" "$out"

step "suspend + resume round-trip (or a fast, honest refusal where the hypervisor cannot snapshot)"
if out="$(timeout 180 "$RACHNA_BIN" suspend </dev/null 2>&1)"; then
  out="$(timeout 180 "$RACHNA_BIN" resume </dev/null 2>&1)" || fail "resume failed: $out"
  out="$(timeout 120 "$RACHNA_BIN" exec "echo back" 2>&1)" || fail "exec after resume failed: $out"
  check "exec works after resume" "back" "$out"
else
  # Linux/Cloud Hypervisor cannot snapshot memory yet: the refusal must be
  # immediate and say why — a 120s hang was measured and fixed.
  check "suspend refuses fast and honestly on this backend" "cannot snapshot" "$out"
fi

step "stop shuts the VM down"
out="$(timeout 120 "$RACHNA_BIN" stop 2>&1)" || fail "stop failed: $out"
out="$(timeout 30 "$RACHNA_BIN" status 2>&1)"; check "status shows stopped after stop" "stopped" "$out"

step "proxy mode enforces the allowlist (needs iron-proxy: RACHNA_IRON_PROXY_BIN or PATH)"
GW="$SMOKE_DIR/gw-app"; mkdir -p "$GW"; cd "$GW"
cat > rachna.nix <<'EOF'
{ tier = "allowlist"; profile = "development"; network.allow = [ "example.com:443" ]; }
EOF
if ! command -v iron-proxy >/dev/null 2>&1 && [ -z "${RACHNA_IRON_PROXY_BIN:-}" ]; then
  printf 'SKIP: iron-proxy not found (set RACHNA_IRON_PROXY_BIN)\n'
else
  start_and_wait "$SMOKE_DIR/start3.out" 240 || fail "proxy-mode start failed: $(cat "$SMOKE_DIR/start3.out")"
  check "proxy mode started" "started" "$(cat "$SMOKE_DIR/start3.out")"
  # The guest's bridge and the host gateway come up asynchronously after the
  # boot marker, so the first CONNECT can race them — retry briefly rather
  # than fail a healthy boot (measured flaky once on each platform).
  granted=""
  for _ in 1 2 3 4 5; do
    granted="$("$RACHNA_BIN" exec "(printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n'; sleep 4) | nc -w 6 127.0.0.1 8080 | head -c 40" 2>&1)" || true
    case "$granted" in *200*) break ;; esac
    sleep 3
  done
  check "allowlisted host gets 200" "200" "$granted"
  denied="$("$RACHNA_BIN" exec "(printf 'CONNECT evil.example.org:443 HTTP/1.1\r\n\r\n'; sleep 4) | nc -w 6 127.0.0.1 8080 | head -c 40" 2>&1)" \
    || fail "denied CONNECT exec failed: $denied"
  check "ungranted host gets 403" "403" "$denied"
  imds="$("$RACHNA_BIN" exec "(printf 'CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n'; sleep 4) | nc -w 6 127.0.0.1 8080 | head -c 40" 2>&1)" \
    || fail "IMDS CONNECT exec failed: $imds"
  check "metadata IP gets 403" "403" "$imds"
  "$RACHNA_BIN" stop >/dev/null 2>&1 || true
fi

printf '\nALL SMOKE STEPS PASSED (scratch cleaned)\n'
