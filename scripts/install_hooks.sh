#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOOK_PATH="${ROOT_DIR}/.git/hooks/pre-commit"

cat > "${HOOK_PATH}" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
"${REPO_ROOT}/scripts/check_trademark.sh"
EOF

chmod +x "${HOOK_PATH}" "${ROOT_DIR}/scripts/check_trademark.sh"
echo "Installed automatic CellFall™ pre-commit trademark hook at ${HOOK_PATH}"
