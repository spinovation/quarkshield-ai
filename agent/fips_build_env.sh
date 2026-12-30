# shellcheck shell=bash
# ==============================================================================
# FIPS 140-3 build settings for every agent binary. SOURCED by
# build_all_and_sign.sh, agent/build_and_sign.sh and agent/build_macos.sh.
#
# GOFIPS140 links the frozen Go Cryptographic Module v1.26.0 (CMVP certificate
# #5581) into the binary and turns FIPS 140-3 mode on by default at run time.
# It is exported, so every "go build" and "go run" in the calling script uses it.
#
# The certificate lists tested operating environments. macOS on Intel
# (darwin/amd64) is NOT one of them: that binary is built the same way, but no
# FIPS claim is made for it.
#
# The TLS prober runs outside FIPS mode, in a child process (agent/probe_isolation.go).
# ==============================================================================
GO_FIPS_MODULE="v1.26.0"   # Go Cryptographic Module v1.26.0, CMVP certificate #5581
GO_FIPS_MIN_GO="1.27.5"    # same as the toolchain line in agent/go.mod

if ! command -v go >/dev/null 2>&1; then
  echo "❌ Go is not installed. Release builds need Go ${GO_FIPS_MIN_GO} or newer." >&2
  exit 1
fi

# GOTOOLCHAIN=local: report the Go that is installed, not one go.mod would download.
_fips_go="$(GOTOOLCHAIN=local go env GOVERSION)"   # e.g. go1.27.5
_fips_have="${_fips_go#go}"
_fips_oldest="$(printf '%s\n%s\n' "$GO_FIPS_MIN_GO" "$_fips_have" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)"
if [ "$_fips_oldest" != "$GO_FIPS_MIN_GO" ]; then
  echo "❌ Go ${_fips_have} is too old: release builds need Go ${GO_FIPS_MIN_GO} or newer for the FIPS module ${GO_FIPS_MODULE} (CMVP #5581)." >&2
  exit 1
fi

_fips_goroot="$(GOTOOLCHAIN=local go env GOROOT)"
if ! ls "$_fips_goroot"/lib/fips140/"$GO_FIPS_MODULE"-*.zip >/dev/null 2>&1; then
  echo "❌ FIPS module ${GO_FIPS_MODULE} (CMVP #5581) is missing: no ${_fips_goroot}/lib/fips140/${GO_FIPS_MODULE}-*.zip. Install an official Go ${GO_FIPS_MIN_GO}+ distribution." >&2
  exit 1
fi

export GOFIPS140="$GO_FIPS_MODULE"
echo "   • FIPS 140-3 build: GOFIPS140=${GOFIPS140} (CMVP #5581) with ${_fips_go}"
unset _fips_go _fips_have _fips_oldest _fips_goroot
