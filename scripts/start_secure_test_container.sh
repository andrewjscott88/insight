#!/usr/bin/env bash
# GitHub Actions owns this masking protocol; the reusable Python helper never prints credentials.
set +x
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
  printf '%s\n' \
    'This wrapper is for GitHub Actions. Run container_test_setup.py directly for a local fixture.' >&2
  exit 1
fi

INSIGHT_FIXTURE_PASSWORD="$(openssl rand -hex 24)"
INSIGHT_FIXTURE_SESSION_SECRET="$(openssl rand -hex 48)"
INSIGHT_FIXTURE_MFA_SECRET="$(python -c \
  "import base64, secrets; print(base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='))")"
export INSIGHT_FIXTURE_PASSWORD INSIGHT_FIXTURE_SESSION_SECRET INSIGHT_FIXTURE_MFA_SECRET

# Register every credential before a child can log an exception or write the runner environment file.
printf '::add-mask::%s\n' "$INSIGHT_FIXTURE_PASSWORD"
printf '::add-mask::%s\n' "$INSIGHT_FIXTURE_SESSION_SECRET"
printf '::add-mask::%s\n' "$INSIGHT_FIXTURE_MFA_SECRET"

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python "$script_directory/container_test_setup.py" "$@"
