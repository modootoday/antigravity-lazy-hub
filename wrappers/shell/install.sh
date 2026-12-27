#!/bin/sh
set -eu

REPO="modootoday/antigravity-lazy-hub"
DEFAULT_VERSION="0.1.0-rc.4"

VERSION="${AGY_LAZY_VERSION:-$DEFAULT_VERSION}"
INSTALL_DIR="${AGY_LAZY_INSTALL_DIR:-${HOME}/.local/bin}"
LIBC="${AGY_LAZY_LIBC:-musl}"

fail() {
  printf 'agy-lazy install error: %s\n' "$1" >&2
  exit 1
}

# Validate SemVer (X.Y.Z or X.Y.Z-rc.N)
case "$VERSION" in
  ""|*[!0-9A-Za-z.-]*)
    fail "invalid AGY_LAZY_VERSION '${VERSION}'"
    ;;
esac
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$' \
  || fail "invalid AGY_LAZY_VERSION '${VERSION}' (expected X.Y.Z or X.Y.Z-rc.N)"

os="$(uname -s)"
arch="$(uname -m)"

case "${os}:${arch}" in
  Linux:x86_64|Linux:amd64)
    case "$LIBC" in
      musl) target="x86_64-unknown-linux-musl" ;;
      gnu) target="x86_64-unknown-linux-gnu" ;;
      *) fail "unsupported AGY_LAZY_LIBC '${LIBC}' (expected musl or gnu)" ;;
    esac
    ;;
  Linux:aarch64|Linux:arm64)
    target="aarch64-unknown-linux-gnu"
    ;;
  Darwin:arm64|Darwin:aarch64)
    target="aarch64-apple-darwin"
    ;;
  Darwin:x86_64|Darwin:amd64)
    target="x86_64-apple-darwin"
    ;;
  *)
    fail "unsupported platform '${os}/${arch}'"
    ;;
esac

download() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    fail "neither curl nor wget is available"
  fi
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    fail "neither sha256sum nor shasum is available"
  fi
}

tag="v${VERSION}"
dir_name="agy-lazy-${tag}-${target}"
archive="${dir_name}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${tag}"

tmp_dir="$(mktemp -d)"
staged_path=""
cleanup() {
  if [ -n "$staged_path" ] && [ -f "$staged_path" ]; then
    rm -f "$staged_path"
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM HUP

archive_path="${tmp_dir}/${archive}"
sums_path="${tmp_dir}/SHA256SUMS"

printf 'Downloading %s...\n' "$archive" >&2
download "${base_url}/${archive}" "$archive_path"
download "${base_url}/SHA256SUMS" "$sums_path"

expected="$(awk -v name="$archive" '
  { sub(/\r$/, "") }
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  {
    file = $2
    sub(/^\*/, "", file)
    if (file == name) {
      print tolower($1)
    }
  }
' "$sums_path")"

[ -n "$expected" ] || fail "SHA256SUMS missing entry for '${archive}'"
line_count="$(printf '%s\n' "$expected" | wc -l | tr -d ' ')"
if [ "$line_count" -ne 1 ]; then
  uniq_count="$(printf '%s\n' "$expected" | sort -u | wc -l | tr -d ' ')"
  [ "$uniq_count" -eq 1 ] || fail "conflicting SHA256SUMS entries for '${archive}'"
  expected="$(printf '%s\n' "$expected" | head -n 1)"
fi
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' \
  || fail "malformed SHA-256 digest for '${archive}'"

actual="$(sha256_file "$archive_path")"
[ "$actual" = "$expected" ] \
  || fail "SHA-256 mismatch for '${archive}': expected ${expected}, got ${actual}"

tar -xzf "$archive_path" -C "$tmp_dir"
bin_src="${tmp_dir}/${dir_name}/agy-lazy"
[ -f "$bin_src" ] || fail "archive missing '${dir_name}/agy-lazy'"

mkdir -p "$INSTALL_DIR"
staged_path="${INSTALL_DIR}/.agy-lazy.new.$$"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$bin_src" "$staged_path"
else
  cp "$bin_src" "$staged_path"
  chmod 0755 "$staged_path"
fi
mv -f "$staged_path" "${INSTALL_DIR}/agy-lazy"
staged_path=""

printf 'Installed agy-lazy %s to %s/agy-lazy\n' "$VERSION" "$INSTALL_DIR"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) printf 'Note: add %s to your PATH to invoke agy-lazy directly.\n' "$INSTALL_DIR" >&2 ;;
esac
