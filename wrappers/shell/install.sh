#!/bin/sh
set -eu

REPO="modootoday/antigravity-lazy-hub"
DEFAULT_VERSION="1.0.0-rc.1"
DEFAULT_BASE_URL="https://github.com/${REPO}/releases/download"

VERSION="${AGY_LAZY_VERSION:-$DEFAULT_VERSION}"
INSTALL_DIR="${AGY_LAZY_INSTALL_DIR:-${HOME}/.local/bin}"
PLUGIN_DIR="${AGY_LAZY_PLUGIN_DIR:-${HOME}/.gemini/config/plugins/agy-lazy}"
NO_PLUGIN_UPDATE="${AGY_LAZY_NO_PLUGIN_UPDATE:-0}"
BASE_URL="${AGY_LAZY_BASE_URL:-$DEFAULT_BASE_URL}"
ARCHIVE_PATH_OVERRIDE="${AGY_LAZY_ARCHIVE_PATH:-}"
SHA256SUMS_PATH_OVERRIDE="${AGY_LAZY_SHA256SUMS_PATH:-}"

fail() {
  printf 'agy-lazy install error: %s\n' "$1" >&2
  exit 1
}

validate_https_url() {
  u="$1"
  label="$2"
  case "$u" in
    https://*) ;;
    *) fail "${label} must use https:// (got '${u}')" ;;
  esac
  rest="${u#https://}"
  [ -n "$rest" ] || fail "${label} is missing host"
  case "$rest" in
    /*) fail "${label} is missing host" ;;
  esac
  authority="${rest%%/*}"
  authority="${authority%%\?*}"
  authority="${authority%%#*}"
  [ -n "$authority" ] || fail "${label} is missing host"
  case "$authority" in
    *@*) fail "${label} must not contain credentials" ;;
  esac
  case "$u" in
    *#*) fail "${label} must not contain URL fragments" ;;
    *\?*) fail "${label} must not contain query parameters" ;;
    *[[:space:]]*) fail "${label} must not contain whitespace" ;;
  esac
}

while :; do
  case "$BASE_URL" in
    */) BASE_URL="${BASE_URL%/}" ;;
    *) break ;;
  esac
done
validate_https_url "$BASE_URL" "AGY_LAZY_BASE_URL"

if [ -n "$ARCHIVE_PATH_OVERRIDE" ] || [ -n "$SHA256SUMS_PATH_OVERRIDE" ]; then
  [ -n "$ARCHIVE_PATH_OVERRIDE" ] && [ -n "$SHA256SUMS_PATH_OVERRIDE" ] \
    || fail "AGY_LAZY_ARCHIVE_PATH and AGY_LAZY_SHA256SUMS_PATH must both be set for offline installation"
  [ -f "$ARCHIVE_PATH_OVERRIDE" ] \
    || fail "AGY_LAZY_ARCHIVE_PATH does not exist or is not a file: '${ARCHIVE_PATH_OVERRIDE}'"
  [ -f "$SHA256SUMS_PATH_OVERRIDE" ] \
    || fail "AGY_LAZY_SHA256SUMS_PATH does not exist or is not a file: '${SHA256SUMS_PATH_OVERRIDE}'"
fi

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
    LIBC="${AGY_LAZY_LIBC:-musl}"
    case "$LIBC" in
      musl) target="x86_64-unknown-linux-musl" ;;
      gnu) target="x86_64-unknown-linux-gnu" ;;
      *) fail "unsupported AGY_LAZY_LIBC '${LIBC}' (expected musl or gnu)" ;;
    esac
    ;;
  Linux:aarch64|Linux:arm64)
    LIBC="${AGY_LAZY_LIBC:-gnu}"
    case "$LIBC" in
      gnu) target="aarch64-unknown-linux-gnu" ;;
      musl) target="aarch64-unknown-linux-musl" ;;
      *) fail "unsupported AGY_LAZY_LIBC '${LIBC}' (expected musl or gnu)" ;;
    esac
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
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- '--https-only'; then
      wget -qO "$out" --https-only --timeout=120 "$url"
    else
      fail "wget does not support --https-only; install curl or GNU wget"
    fi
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
base_url="${BASE_URL}/${tag}"

tmp_dir="$(mktemp -d)"
staged_path=""
tmp_plugin=""
cleanup() {
  if [ -n "$staged_path" ] && [ -f "$staged_path" ]; then
    rm -f "$staged_path"
  fi
  if [ -n "$tmp_plugin" ] && [ -f "$tmp_plugin" ]; then
    rm -f "$tmp_plugin"
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 129' HUP
trap 'cleanup; trap - EXIT; exit 130' INT
trap 'cleanup; trap - EXIT; exit 143' TERM

if [ -n "$ARCHIVE_PATH_OVERRIDE" ]; then
  archive_path="$ARCHIVE_PATH_OVERRIDE"
  sums_path="$SHA256SUMS_PATH_OVERRIDE"
  printf 'Using offline archive %s...\n' "$archive_path" >&2
else
  archive_path="${tmp_dir}/${archive}"
  sums_path="${tmp_dir}/SHA256SUMS"
  printf 'Downloading %s...\n' "$archive" >&2
  download "${base_url}/${archive}" "$archive_path"
  download "${base_url}/SHA256SUMS" "$sums_path"
fi

if ! expected="$(awk -v name="$archive" '
  { sub(/\r$/, "") }
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  {
    if (NF != 2 || length($1) != 64 || tolower($1) !~ /^[0-9a-f]+$/) {
      exit 2
    }
    file = $2
    sub(/^\*/, "", file)
    if (file == "") {
      exit 2
    }
    if (file == name) {
      print tolower($1)
    }
  }
' "$sums_path")"; then
  fail "malformed SHA256SUMS entry"
fi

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

tar -tvzf "$archive_path" | awk '
  {
    if ($0 ~ /^[[:space:]]*$/) next
    t = substr($0, 1, 1)
    if (t != "-" && t != "d") exit 2
  }
' || fail "archive contains forbidden non-regular/non-directory entries"
tar -tzf "$archive_path" | awk '
  {
    sub(/\r$/, "")
    if ($0 ~ /^\// || $0 ~ /^[A-Za-z]:/ || $0 ~ /(^|\/)\.\.(\/|$)/) exit 2
  }
' || fail "archive contains unsafe path entries"
tar --no-same-owner --no-same-permissions -xzf "$archive_path" -C "$tmp_dir"
bin_src="${tmp_dir}/${dir_name}/agy-lazy"
[ -f "$bin_src" ] || fail "archive missing '${dir_name}/agy-lazy'"

mkdir -p "$INSTALL_DIR"
staged_path="$(mktemp "${INSTALL_DIR}/.agy-lazy.new.XXXXXXXXXX")"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$bin_src" "$staged_path"
else
  cp "$bin_src" "$staged_path"
  chmod 0755 "$staged_path"
fi
mv -f "$staged_path" "${INSTALL_DIR}/agy-lazy"
staged_path=""

printf 'Installed agy-lazy %s to %s/agy-lazy\n' "$VERSION" "$INSTALL_DIR"

# In-place live plugin update (never renames $PLUGIN_DIR; writes plugin.json LAST for HMR).
if [ "$NO_PLUGIN_UPDATE" != "1" ] && [ -f "${PLUGIN_DIR}/.antigravity-plugin/plugin.json" ] && [ -d "${tmp_dir}/${dir_name}/plugin" ]; then
  plugin_src="${tmp_dir}/${dir_name}/plugin"
  for rel_file in \
    "assets/logo.svg" \
    "rules/AGENTS.md" \
    "mcp_config.json" \
    "hooks.json" \
    "scripts/agy-lazy-mcp.mjs" \
    "scripts/agy-lazy-hmr.mjs" \
    "scripts/agy-lazy-session-hook.mjs" \
    ".antigravity-plugin/plugin.json"; do
    src_file="${plugin_src}/${rel_file}"
    if [ -f "$src_file" ]; then
      dst_file="${PLUGIN_DIR}/${rel_file}"
      dst_parent="$(dirname "$dst_file")"
      mkdir -p "$dst_parent"
      tmp_plugin="$(mktemp "${dst_parent}/.agy-lazy-upd.XXXXXXXXXX")"
      cp "$src_file" "$tmp_plugin"
      case "$rel_file" in
        scripts/*.mjs) chmod 0755 "$tmp_plugin" ;;
        *) chmod 0644 "$tmp_plugin" ;;
      esac
      mv -f "$tmp_plugin" "$dst_file"
      tmp_plugin=""
    fi
  done
  printf 'Updated Antigravity plugin in-place at %s (%s); running HMR will hot-reload automatically.\n' "$PLUGIN_DIR" "$VERSION"
fi
norm_install_dir="$INSTALL_DIR"
while :; do
  case "$norm_install_dir" in
    ?*/) norm_install_dir="${norm_install_dir%/}" ;;
    *) break ;;
  esac
done
in_path=0
remaining_path="${PATH:-}:"
while [ -n "$remaining_path" ]; do
  path_entry="${remaining_path%%:*}"
  remaining_path="${remaining_path#*:}"
  if [ -n "$path_entry" ]; then
    norm_entry="$path_entry"
    while :; do
      case "$norm_entry" in
        ?*/) norm_entry="${norm_entry%/}" ;;
        *) break ;;
      esac
    done
    if [ "$norm_entry" = "$norm_install_dir" ]; then
      in_path=1
      break
    fi
  fi
done
if [ "$in_path" -ne 1 ]; then
  printf 'Note: add %s to your PATH to invoke agy-lazy directly.\n' "$INSTALL_DIR" >&2
fi
