#!/usr/bin/env bash
set -euo pipefail

REPO="${STACY_REPO:-IsmeetXD/Stacy}"
VERSION="${STACY_VERSION:-latest}"
INSTALL_DIR="${STACY_INSTALL_DIR:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    -v|--version)
      VERSION="$2"
      shift 2
      ;;
    -d|--dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help)
      cat <<EOF
Usage: install.sh [--version TAG] [--dir INSTALL_DIR]

Environment overrides:
  STACY_REPO         GitHub repository (default: IsmeetXD/Stacy)
  STACY_VERSION      Release tag or 'latest' (default: latest)
  STACY_INSTALL_DIR  Destination directory
  STACY_LIBC         Force 'gnu' or 'musl' on Linux
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"

fetch_url() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "Error: neither curl nor wget is installed." >&2
    exit 1
  fi
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v sha256 >/dev/null 2>&1; then
    sha256 -q "$file"
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    echo "Error: no SHA-256 tool found (sha256sum, shasum, sha256, or openssl)." >&2
    exit 1
  fi
}

detect_linux_libc() {
  if [ -n "${STACY_LIBC:-}" ]; then
    echo "$STACY_LIBC"
    return
  fi
  if ls /lib/ld-musl-*.so* >/dev/null 2>&1 || ( (ldd --version 2>&1 || true) | grep -qi musl ); then
    echo "musl"
    return
  fi
  # Match the trailing glibc version on line 1 (e.g. "ldd (Debian GLIBC 2.36-9+deb12u7) 2.36").
  local first_line glibc_ver major minor
  first_line="$( (ldd --version 2>&1 || true) | head -n1 )"
  glibc_ver="$(printf '%s\n' "$first_line" | awk '{print $NF}' | grep -oE '^[0-9]+\.[0-9]+' || true)"
  if [ -z "$glibc_ver" ]; then
    glibc_ver="$(printf '%s\n' "$first_line" | grep -oE '[0-9]+\.[0-9]+' | tail -n1 || true)"
  fi
  if [ -n "$glibc_ver" ]; then
    major="${glibc_ver%%.*}"
    minor="${glibc_ver#*.}"
    if [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 35 ]; }; then
      echo "gnu"
      return
    fi
  fi
  # Default to static musl on older or unrecognized Linux environments for maximum compatibility.
  echo "musl"
}

case "$OS" in
  Darwin)  os_part="apple-darwin" ;;
  Linux)   os_part="unknown-linux-$(detect_linux_libc)" ;;
  FreeBSD) os_part="unknown-freebsd" ;;
  MINGW*|MSYS*|CYGWIN*)
    echo "Windows detected: download stacy-x86_64-pc-windows-msvc.zip or stacy-aarch64-pc-windows-msvc.zip from https://github.com/${REPO}/releases" >&2
    exit 1
    ;;
  *)
    echo "Unsupported OS: $OS (check https://github.com/${REPO}/releases)" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64)   arch_part="x86_64" ;;
  arm64|aarch64)  arch_part="aarch64" ;;
  *)
    echo "Unsupported CPU architecture: $ARCH" >&2
    exit 1
    ;;
esac

ARCHIVE="stacy-${arch_part}-${os_part}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} from ${REPO} (${VERSION})..."
if ! fetch_url "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"; then
  echo "Failed to download ${BASE_URL}/${ARCHIVE}." >&2
  echo "Check https://github.com/${REPO}/releases or build from source with Cargo:" >&2
  echo "  cargo install --git https://github.com/${REPO} stacy-cli" >&2
  exit 1
fi
fetch_url "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi

ACTUAL="$(sha256_file "${TMP_DIR}/${ARCHIVE}")"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Checksum mismatch! Expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
chmod +x "${TMP_DIR}/stacy"

if [ -n "$INSTALL_DIR" ]; then
  DEST_DIR="$INSTALL_DIR"
  mkdir -p "$DEST_DIR"
elif [ -w "/opt/homebrew/bin" ]; then
  DEST_DIR="/opt/homebrew/bin"
elif [ -w "/usr/local/bin" ]; then
  DEST_DIR="/usr/local/bin"
else
  DEST_DIR="${HOME}/.local/bin"
  mkdir -p "$DEST_DIR"
fi

mv "${TMP_DIR}/stacy" "${DEST_DIR}/stacy"
if [ "$OS" = "Darwin" ]; then
  xattr -d com.apple.quarantine "${DEST_DIR}/stacy" 2>/dev/null || true
fi

echo "Installed stacy to ${DEST_DIR}/stacy"
case ":${PATH}:" in
  *":${DEST_DIR}:"*) ;;
  *) echo "Add ${DEST_DIR} to your PATH: export PATH=\"${DEST_DIR}:\$PATH\"" ;;
esac
"${DEST_DIR}/stacy" --version
