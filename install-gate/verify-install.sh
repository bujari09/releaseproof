#!/usr/bin/env bash
# Install a release only if ReleaseProof verifies it.
#
#   install-gate/verify-install.sh [--expect <publisher domain>] <file> -- <install command...>
#
# The install command runs only when the verdict is VERIFIED. Otherwise nothing is installed and the
# script exits with the verify code: 2 revoked, 3 modified or unknown, 4 tampered record, 5 untrusted publisher.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cli="$here/../src/cli.js"

expect=()
if [ "${1:-}" = "--expect" ]; then expect=(--expect "$2"); shift 2; fi
file="${1:-}"; shift || true
if [ -z "$file" ] || [ "${1:-}" != "--" ] || [ $# -lt 2 ]; then
  echo "Usage: $0 [--expect <publisher domain>] <file> -- <install command...>" >&2
  exit 1
fi
shift

node "$cli" verify "$file" "${expect[@]}"
code=$?
if [ $code -ne 0 ]; then
  echo "ReleaseProof: $file was NOT installed (verify exit code $code)." >&2
  exit $code
fi
echo "ReleaseProof: $file is verified, installing."
exec "$@"
