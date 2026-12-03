#!/usr/bin/env bash
set -euo pipefail

REPO="${STACY_REPO:-IsmeetXD/Stacy}"
VERSION="${STACY_VERSION:-latest}"

OS="$(uname -s)"
ARCH="$(uname -m)"

detect_linux_libc() {
  if [ -n "${STACY_LIBC:-}" ]; then
    echo "$STACY_LIBC"
    return
  fi
  if ls /lib/ld-musl-*.so* >/dev/null 2>&1 || ( (ldd --version 2>&1 || true) | grep -qi musl ); then
    echo "musl"
    return
  fi
  glibc_ver="$( (ldd --version 2>&1 || true) | head -n1 | grep -oE '[0-9]+\.[0-9]+' | tail -n1 || true )"
  if [ -n "$glibc_ver" ]; then
    major="${glibc_ver%%.*}"
    minor="${glibc_ver#*.}"
    if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 35 ]; }; then
      echo "musl"
      return
    fi
  fi
  echo "gnu"
}

case "$OS" in
  Darwin) os_part="apple-darwin" ;;
  Linux)  os_part="unknown-linux-$(detect_linux_libc)" ;;
  *)
    echo "Unsupported OS: $OS (download Windows binaries from https://github.com/${REPO}/releases)" >&2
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
if ! curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"; then
  echo "Failed to download ${BASE_URL}/${ARCHIVE}." >&2
  echo "Check https://github.com/${REPO}/releases or build from source with Cargo:" >&2
  echo "  cargo install --git https://github.com/${REPO} stacy-cli" >&2
  exit 1
fi
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum found" >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Checksum mismatch! Expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
chmod +x "${TMP_DIR}/stacy"

if [ -n "${STACY_INSTALL_DIR:-}" ]; then
  DEST_DIR="$STACY_INSTALL_DIR"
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
