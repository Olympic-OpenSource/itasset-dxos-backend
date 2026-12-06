#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

missing_count=0
checked_count=0

while IFS= read -r -d '' file; do
  checked_count=$((checked_count + 1))
  if ! head -n 3 "${file}" | grep -q "SPDX-License-Identifier: Apache-2.0"; then
    echo "[MISSING SPDX] ${file#./}" >&2
    missing_count=$((missing_count + 1))
  fi
done < <(
  find . \
    \( -path './.git' -o -path './node_modules' -o -path './.venv' -o -path './pgdata' -o -path './minio_data' -o -path './n8n_data' \) -prune \
    -o -type f \
    ! -name 'LICENSE' ! -name '.gitkeep' ! -name '*.json' ! -name '*.md' \
    \( -name '*.py' -o -name '*.sh' -o -name '*.ps1' -o -name '*.sql' -o -name '*.yml' -o -name '*.yaml' -o -name 'Dockerfile*' -o -name 'requirements*.txt' -o -name '*.ts' -o -name '*.tsx' -o -name '*.js' \) \
    -print0
)

if [ "${missing_count}" -gt 0 ]; then
  echo "[FAIL] ${missing_count} file(s) missing 'SPDX-License-Identifier: Apache-2.0' in top 3 lines (checked ${checked_count})." >&2
  exit 1
fi

echo "[PASS] All ${checked_count} source/config file(s) contain 'SPDX-License-Identifier: Apache-2.0'."
exit 0
