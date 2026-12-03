#!/bin/sh
# Guard for the scoped RustSec exception in .cargo/audit.toml / deny.toml:
#   RUSTSEC-2026-0620  curve25519-dalek 4.1.3
#   "Scalar Multiplication Arithmetic Bug in AVX-512 Backend" (patched >= 5.1.0;
#   no fixed 4.x release).
#
# In curve25519-dalek 4.0.0-4.1.3 the AVX-512 backend exists only under
# cfg(nightly): src/backend/mod.rs:49 declares it with
# `#[cfg(all(curve25519_dalek_backend = "simd", nightly))]`, and build.rs:38-44
# emits `nightly` only when rustc reports the nightly channel. The advisory
# lists "compile on stable" as the workaround for these versions. This
# workspace pins stable 1.88.0 and every CI and release build path uses it, so
# the affected code is not compiled into anything built here.
#
# The exception is only sound while ALL of the following hold, and this script
# fails (`::error::`) when any of them stops holding:
#   1. Cargo.lock holds exactly one curve25519-dalek, the reviewed 4.1.3
#      (checksum pinned). >= 5.1.0 is the fix, so the exception must then go;
#      any other version needs a new review (5.0.0 can select the backend on
#      stable rustc >= 1.89).
#   2. rust-toolchain.toml pins the channel to exactly "1.88.0".
#   3. the rustc this checkout resolves is that stable release (not nightly,
#      beta or a dev build).
#   4. nothing sets a curve25519_dalek_backend cfg, a target-cpu or a target
#      feature: not .cargo/config*, not RUSTFLAGS in the environment, and not
#      the build paths below.
#   5. the build paths build with the pinned stable toolchain: every Rust image
#      in the Dockerfiles is rust:1.88.0-* pinned by digest, and the workflows
#      and build script name no nightly, no RUSTUP_TOOLCHAIN override and no
#      toolchain action.
#   6. .cargo/audit.toml and deny.toml agree on the exception.
# Remove the exception (both lists), this script and its step in rust-ci.yml
# once Cargo.lock moves curve25519-dalek to >= 5.1.0.
#
# POSIX sh; needs awk, grep, sed and rustc.
# Run locally:  sh scripts/check-curve25519-dalek-exception.sh
# CURVE_GUARD_ROOT=<dir> checks another checkout (used to test the guard itself).
set -u
ROOT="${CURVE_GUARD_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || { echo "::error::RUSTSEC-2026-0620 guard: cannot enter $ROOT"; exit 1; }

ADV=RUSTSEC-2026-0620
LOCK=Cargo.lock
AUDIT=.cargo/audit.toml
DENY=deny.toml
TOOLCHAIN_FILE=rust-toolchain.toml
PINNED=1.88.0
REVIEWED_VERSION=4.1.3
REVIEWED_CHECKSUM=97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be
DOCKERFILES="Dockerfile tools/release/native.Dockerfile"
BUILD_PATHS=".github/workflows/rust-ci.yml
.github/workflows/native-release-ci.yml
.github/workflows/release-native.yml
.github/workflows/docker-image.yml
.github/workflows/release-image.yml
tools/release/build-native.sh
$DOCKERFILES"
# Tokens that would select or enable the vector backends, or force a CPU.
FLAG_TOKENS='curve25519_dalek_backend|target-cpu|target-feature|avx512'
# Tokens that would move a build path off the pinned stable toolchain.
TOOLCHAIN_TOKENS='nightly|[+]beta|RUSTUP_TOOLCHAIN|rust-toolchain@|rustup (default|override|toolchain install)'

failures=0
fail() { echo "::error::$ADV guard: $1"; failures=$((failures + 1)); }
ok() { echo "ok - $1"; }

# The file without its comment lines (first non-blank character '#').
code_of() { grep -v '^[[:space:]]*#' "$1"; }

# Is the advisory listed as an ignore entry (a quoted string on its own line)?
ignored_in() { grep -Eq "^[[:space:]]*\"$ADV\",?[[:space:]]*(#.*)?\$" "$1" 2>/dev/null; }

ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n | head -n1)" = "$2" ]; }

[ -f "$LOCK" ] || { echo "::error::$ADV guard: $LOCK missing in $ROOT"; exit 1; }

# (6) the two ignore lists agree, and the exception still exists.
in_audit=0; ignored_in "$AUDIT" && in_audit=1
in_deny=0; ignored_in "$DENY" && in_deny=1
if [ "$in_audit" != "$in_deny" ]; then
  fail "$ADV is ignored in only one of $AUDIT and $DENY; keep the two lists identical"
elif [ "$in_audit" = 0 ]; then
  fail "$ADV is no longer ignored; delete this guard and its step in rust-ci.yml"
else
  ok "$ADV is ignored in both $AUDIT and $DENY"
fi

# (1) exactly one curve25519-dalek, the reviewed release.
copies="$(awk '
  function emit() { if (name == "curve25519-dalek") print version " " checksum }
  /^\[\[package\]\]$/ { emit(); name = ""; version = ""; checksum = ""; next }
  /^name = "/     { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name); next }
  /^version = "/  { version = $0; sub(/^version = "/, "", version); sub(/"$/, "", version); next }
  /^checksum = "/ { checksum = $0; sub(/^checksum = "/, "", checksum); sub(/"$/, "", checksum); next }
  END { emit() }
' "$LOCK")"
count="$(printf '%s' "$copies" | grep -c . || true)"
if [ "$count" = 0 ]; then
  fail "curve25519-dalek has left $LOCK; remove the $ADV exception"
elif [ "$count" != 1 ]; then
  fail "$LOCK holds $count copies of curve25519-dalek ($(printf '%s' "$copies" | cut -d' ' -f1 | tr '\n' ' ')); the exception covers only the reviewed $REVIEWED_VERSION"
else
  v="${copies%% *}"; sum="${copies#* }"
  if [ "$v" = "$REVIEWED_VERSION" ] && [ "$sum" = "$REVIEWED_CHECKSUM" ]; then
    ok "curve25519-dalek in $LOCK is the reviewed $REVIEWED_VERSION (checksum pinned)"
  elif ver_ge "$v" 5.1.0; then
    fail "curve25519-dalek is $v (>= 5.1.0, patched); remove the $ADV exception"
  else
    fail "curve25519-dalek in $LOCK is $v ($sum), not the reviewed $REVIEWED_VERSION ($REVIEWED_CHECKSUM); re-review $ADV"
  fi
fi

# (2) the pinned toolchain.
channel="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/ {print $2; exit}' "$TOOLCHAIN_FILE" 2>/dev/null)"
if [ "$channel" = "$PINNED" ]; then
  ok "$TOOLCHAIN_FILE pins stable $PINNED"
else
  fail "$TOOLCHAIN_FILE channel is \"$channel\", not the reviewed stable \"$PINNED\""
fi

# (3) the rustc in use is that stable release. Only meaningful under the pin.
if [ "$channel" = "$PINNED" ]; then
  if vv="$(rustc -vV 2>/dev/null)"; then
    release="$(printf '%s\n' "$vv" | sed -n 's/^release: //p')"
    first="$(printf '%s\n' "$vv" | head -n1)"
    if [ "$release" = "$PINNED" ] && ! printf '%s' "$first" | grep -Eq 'nightly|beta|dev'; then
      ok "rustc in use is stable $release ($first)"
    else
      fail "rustc in use is \"$first\" (release \"$release\"), not stable $PINNED"
    fi
  else
    fail "cannot run rustc to confirm the stable $PINNED toolchain"
  fi
fi

# (4) no backend, CPU or target-feature override in cargo config or the environment.
for f in .cargo/config .cargo/config.toml; do
  [ -f "$f" ] || continue
  hits="$(code_of "$f" | grep -En "rustflags|$FLAG_TOKENS" || true)"
  [ -z "$hits" ] && ok "$f sets no rustflags, backend cfg, target-cpu or target feature" \
    || fail "$f sets compiler flags: $(printf '%s' "$hits" | head -n3 | tr '\n' ' ')"
done
before=$failures
for var in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS; do
  val="$(printenv "$var" 2>/dev/null || true)"
  if printf '%s' "$val" | grep -Eq "$FLAG_TOKENS"; then
    fail "$var in this environment sets a backend cfg, target-cpu or target feature: $val"
  fi
done
[ "$failures" = "$before" ] && ok "RUSTFLAGS in this environment set no backend cfg, target-cpu or target feature"

# (4, 5) the build paths: no flag override, no toolchain override.
before=$failures
for f in $BUILD_PATHS; do
  if [ ! -f "$f" ]; then
    fail "build path $f is missing; re-review the list in this script"
    continue
  fi
  hits="$(code_of "$f" | grep -En "$FLAG_TOKENS" || true)"
  [ -z "$hits" ] || fail "$f sets a backend cfg, target-cpu or target feature: $(printf '%s' "$hits" | head -n3 | tr '\n' ' ')"
  hits="$(code_of "$f" | grep -En "$TOOLCHAIN_TOKENS" || true)"
  [ -z "$hits" ] || fail "$f moves off the pinned stable toolchain: $(printf '%s' "$hits" | head -n3 | tr '\n' ' ')"
done
[ "$failures" = "$before" ] && ok "the build paths set no backend cfg, target-cpu, target feature or toolchain override"

# (5) every Rust image in the Dockerfiles is the pinned stable release, by digest.
for f in $DOCKERFILES; do
  [ -f "$f" ] || continue
  images="$(code_of "$f" | grep -Ei '^[[:space:]]*FROM[[:space:]]+[^[:space:]]*rust' | awk '{print $2}')"
  if [ -z "$images" ]; then
    fail "$f has no Rust builder image; re-review the build paths"
    continue
  fi
  for img in $images; do
    if printf '%s' "$img" | grep -Eq "^rust:$(printf '%s' "$PINNED" | sed 's/\./\\./g')-[a-z0-9.-]+@sha256:[0-9a-f]{64}\$"; then
      ok "$f builds in $img"
    else
      fail "$f builds in $img, not rust:$PINNED-* pinned by digest"
    fi
  done
done

if [ "$failures" -ne 0 ]; then
  echo "$ADV guard: $failures check(s) failed"
  exit 1
fi
echo "$ADV guard: all checks passed"
