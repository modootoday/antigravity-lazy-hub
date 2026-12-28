#!/bin/sh
set -eu

REPO="modootoday/antigravity-lazy-hub"
DEFAULT_VERSION="1.1.0-rc.1"
DEFAULT_BASE_URL="https://github.com/${REPO}/releases/download"

VERSION="${AGY_LAZY_VERSION:-$DEFAULT_VERSION}"
NO_PLUGIN_UPDATE="${AGY_LAZY_NO_PLUGIN_UPDATE:-0}"
BASE_URL="${AGY_LAZY_BASE_URL:-$DEFAULT_BASE_URL}"
ARCHIVE_PATH_OVERRIDE="${AGY_LAZY_ARCHIVE_PATH:-}"
SHA256SUMS_PATH_OVERRIDE="${AGY_LAZY_SHA256SUMS_PATH:-}"

fail() {
  printf 'agy-lazy install error: %s\n' "$1" >&2
  exit 1
}

SAFE_HOME="${HOME:-}"
if [ -n "${AGY_LAZY_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$AGY_LAZY_INSTALL_DIR"
else
  [ -n "$SAFE_HOME" ] || fail "HOME is unset or empty; set AGY_LAZY_INSTALL_DIR explicitly"
  INSTALL_DIR="${SAFE_HOME}/.local/bin"
fi
if [ -n "${AGY_LAZY_PLUGIN_DIR:-}" ]; then
  PLUGIN_DIR="$AGY_LAZY_PLUGIN_DIR"
else
  if [ -z "$SAFE_HOME" ] && [ "$NO_PLUGIN_UPDATE" != "1" ]; then
    fail "HOME is unset or empty; set AGY_LAZY_PLUGIN_DIR or AGY_LAZY_NO_PLUGIN_UPDATE=1"
  fi
  PLUGIN_DIR="${SAFE_HOME:+${SAFE_HOME}/.gemini/config/plugins/agy-lazy}"
fi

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
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 --retry 2 "$url" -o "$out"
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

tmp_dir=""
staged_path=""
tmp_plugin=""
bak_plugin=""
in_flight_dst=""
in_flight_bak=""
rollback_log=""
plugin_update_committed=0
tab="$(printf '\t')"
rollback_plugin() {
  if [ -n "$in_flight_bak" ] && [ -f "$in_flight_bak" ] && [ -n "$in_flight_dst" ] && [ ! -e "$in_flight_dst" ]; then
    mv -f "$in_flight_bak" "$in_flight_dst" 2>/dev/null || true
    in_flight_bak=""
    in_flight_dst=""
    bak_plugin=""
  fi
  if [ -n "$rollback_log" ] && [ -f "$rollback_log" ]; then
    # Restore in reverse order using awk/while.
    # Format: <existed>\t<rel_file>\t<bak_name>
    # rel_file is from a fixed allowlist; bak_name is a mktemp basename in the same parent dir.
    tac_lines="$(awk '{ lines[NR] = $0 } END { for (i = NR; i >= 1; i--) print lines[i] }' "$rollback_log" 2>/dev/null || true)"
    if [ -n "$tac_lines" ]; then
      printf '%s\n' "$tac_lines" | while IFS="$tab" read -r existed rel_f bak_name; do
        [ -n "$rel_f" ] || continue
        dst_f="${PLUGIN_DIR}/${rel_f}"
        dst_p="$(dirname "$dst_f")"
        if [ "$existed" = "1" ] && [ -n "$bak_name" ] && [ -f "${dst_p}/${bak_name}" ]; then
          mv -f "${dst_p}/${bak_name}" "$dst_f" 2>/dev/null || true
        elif [ "$existed" = "0" ] && [ -f "$dst_f" ]; then
          rm -f "$dst_f" 2>/dev/null || true
        fi
      done
    fi
  fi
}
cleanup() {
  if [ -n "$in_flight_bak" ] && [ -f "$in_flight_bak" ] && [ -n "$in_flight_dst" ] && [ ! -e "$in_flight_dst" ]; then
    mv -f "$in_flight_bak" "$in_flight_dst" 2>/dev/null || true
    in_flight_bak=""
    in_flight_dst=""
    bak_plugin=""
  fi
  if [ "$plugin_update_committed" != "1" ] && [ -n "$rollback_log" ] && [ -s "$rollback_log" ]; then
    rollback_plugin
  fi
  if [ -n "$staged_path" ] && [ -f "$staged_path" ]; then
    rm -f "$staged_path"
  fi
  if [ -n "$tmp_plugin" ] && [ -f "$tmp_plugin" ]; then
    rm -f "$tmp_plugin"
  fi
  if [ -n "$bak_plugin" ] && [ -f "$bak_plugin" ]; then
    rm -f "$bak_plugin"
  fi
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 129' HUP
trap 'cleanup; trap - EXIT; exit 130' INT
trap 'cleanup; trap - EXIT; exit 143' TERM
tmp_dir="$(mktemp -d)"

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

tar_verbose="$(LC_ALL=C tar -tvzf "$archive_path")" \
  || fail "failed to inspect archive contents (tar -tvzf)"
printf '%s\n' "$tar_verbose" | LC_ALL=C awk '
  {
    if ($0 ~ /^[[:space:]]*$/) next
    t = substr($0, 1, 1)
    if (t != "-" && t != "d") exit 2
  }
' || fail "archive contains forbidden non-regular/non-directory entries"
tar_names="$(LC_ALL=C tar -tzf "$archive_path")" \
  || fail "failed to list archive entries (tar -tzf)"
printf '%s\n' "$tar_names" | LC_ALL=C awk '
  {
    if ($0 ~ /[\001-\014\016-\037\177]/) exit 2
    sub(/\r$/, "")
    if ($0 ~ /\r/ || $0 ~ /^\// || $0 ~ /^[A-Za-z]:/ || $0 ~ /\\/ || $0 ~ /(^|\/)\.\.(\/|$)/) exit 2
  }
' || fail "archive contains unsafe path entries"
tar_help="$(tar --help 2>&1 || true)"
if printf '%s\n' "$tar_help" | grep -q -- '--no-same-owner' && \
   printf '%s\n' "$tar_help" | grep -q -- '--no-same-permissions'; then
  tar --no-same-owner --no-same-permissions -xzf "$archive_path" -C "$tmp_dir"
else
  tar -xzf "$archive_path" -C "$tmp_dir"
fi
[ ! -L "${tmp_dir}/${dir_name}" ] || fail "archive extracted directory '${dir_name}' is a symlink"
bin_src="${tmp_dir}/${dir_name}/agy-lazy"
[ ! -L "$bin_src" ] && [ -f "$bin_src" ] || fail "archive missing regular file '${dir_name}/agy-lazy'"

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
if [ "$NO_PLUGIN_UPDATE" != "1" ] && [ -n "$PLUGIN_DIR" ] && [ -f "${PLUGIN_DIR}/.antigravity-plugin/plugin.json" ] && [ -d "${tmp_dir}/${dir_name}/plugin" ]; then
  [ ! -L "$PLUGIN_DIR" ] || fail "refusing to update symlink plugin directory '${PLUGIN_DIR}'"
  plugin_src="${tmp_dir}/${dir_name}/plugin"
  rollback_log="${tmp_dir}/plugin-rollback.log"
  : > "$rollback_log"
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
      if [ -L "$src_file" ]; then
        rollback_plugin
        fail "refusing symlink plugin source file '${src_file}'"
      fi
      dst_file="${PLUGIN_DIR}/${rel_file}"
      dst_parent="$(dirname "$dst_file")"
      if ! mkdir -p "$dst_parent"; then
        rollback_plugin
        fail "failed to create plugin directory '${dst_parent}'"
      fi
      if [ -L "$dst_parent" ]; then
        rollback_plugin
        fail "refusing to write inside symlink directory '${dst_parent}'"
      fi
      if [ -L "$dst_file" ]; then
        rollback_plugin
        fail "refusing to overwrite symlink plugin file '${dst_file}'"
      fi
      if ! tmp_plugin="$(mktemp "${dst_parent}/.agy-lazy-upd.XXXXXXXXXX")"; then
        tmp_plugin=""
        rollback_plugin
        fail "failed to create temp file for plugin file '${rel_file}'"
      fi
      if ! cp "$src_file" "$tmp_plugin"; then
        rollback_plugin
        fail "failed to stage plugin file '${rel_file}'"
      fi
      case "$rel_file" in
        scripts/*.mjs)
          if ! chmod 0755 "$tmp_plugin"; then
            rollback_plugin
            fail "failed to set mode on plugin file '${rel_file}'"
          fi
          ;;
        *)
          if ! chmod 0644 "$tmp_plugin"; then
            rollback_plugin
            fail "failed to set mode on plugin file '${rel_file}'"
          fi
          ;;
      esac
      existed=0
      bak_plugin=""
      bak_name=""
      if [ -f "$dst_file" ]; then
        existed=1
        if ! bak_plugin="$(mktemp "${dst_parent}/.agy-lazy-bak.XXXXXXXXXX")"; then
          bak_plugin=""
          rollback_plugin
          fail "failed to create backup file for plugin file '${rel_file}'"
        fi
        bak_name="$(basename "$bak_plugin")"
        in_flight_dst="$dst_file"
        in_flight_bak="$bak_plugin"
        if ! mv -f "$dst_file" "$bak_plugin"; then
          in_flight_dst=""
          in_flight_bak=""
          rollback_plugin
          fail "failed to back up existing plugin file '${rel_file}'"
        fi
      fi
      if ! printf '%s\t%s\t%s\n' "$existed" "$rel_file" "$bak_name" >> "$rollback_log"; then
        if [ "$existed" = "1" ] && [ -n "$bak_plugin" ] && [ -f "$bak_plugin" ]; then
          mv -f "$bak_plugin" "$dst_file" 2>/dev/null || true
        fi
        bak_plugin=""
        in_flight_bak=""
        in_flight_dst=""
        rollback_plugin
        fail "failed to record rollback entry for plugin file '${rel_file}'"
      fi
      # Log entry is now durable before replacing dst_file, closing the mv->log signal window.
      bak_plugin=""
      in_flight_bak=""
      in_flight_dst=""
      if ! mv -f "$tmp_plugin" "$dst_file"; then
        rollback_plugin
        fail "failed to install plugin file '${rel_file}'"
      fi
      tmp_plugin=""
    fi
  done
  plugin_update_committed=1
  while IFS="$tab" read -r _existed rel_f bak_name; do
    if [ -n "$rel_f" ] && [ -n "$bak_name" ]; then
      bak_f="$(dirname "${PLUGIN_DIR}/${rel_f}")/${bak_name}"
      if [ -f "$bak_f" ]; then
        rm -f "$bak_f" 2>/dev/null || true
      fi
    fi
  done < "$rollback_log"
  rollback_log=""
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
