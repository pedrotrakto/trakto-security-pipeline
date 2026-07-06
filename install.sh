#!/usr/bin/env bash
# Instala o Security Pipeline da Trakto em qualquer repositório.
#
#   curl -sSL https://raw.githubusercontent.com/pedrotrakto/trakto-security-pipeline/main/install.sh | bash
#
#   ./install.sh /caminho/do/repo
#   CODEOWNER=@trakto/repo-admins ./install.sh

set -euo pipefail

PIPELINE_REPO="${PIPELINE_REPO:-pedrotrakto/trakto-security-pipeline}"
PIPELINE_REF="${PIPELINE_REF:-main}"
CODEOWNER="${CODEOWNER:-@trakto/repo-admins}"

log() { printf '→ %s\n' "$*"; }
die() { printf '✗ %s\n' "$*" >&2; exit 1; }

TARGET_DIR="${1:-.}"
[ -d "$TARGET_DIR" ] || die "Diretório não encontrado: $TARGET_DIR"
cd "$TARGET_DIR"
[ -d .git ] || die "Não é um repositório git: $(pwd)"

log "Instalando Security Pipeline em $(basename "$(pwd)")"

mkdir -p .github/workflows .github/scripts .github/eslint-tools docs

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || SCRIPT_DIR=""

if [ -n "$SCRIPT_DIR" ] && [ -f "${SCRIPT_DIR}/.github/workflows/security.yml" ]; then
  SOURCE_DIR="${SCRIPT_DIR}"
  log "Usando source local: ${SOURCE_DIR}"
else
  SOURCE_DIR="$(mktemp -d)"
  log "Baixando de ${PIPELINE_REPO}@${PIPELINE_REF}..."
  if command -v gh >/dev/null 2>&1; then
    gh repo clone "${PIPELINE_REPO}" "${SOURCE_DIR}" -- --branch "${PIPELINE_REF}" --depth 1 2>/dev/null \
      || git clone --depth 1 -b "${PIPELINE_REF}" "https://github.com/${PIPELINE_REPO}.git" "${SOURCE_DIR}"
  else
    git clone --depth 1 -b "${PIPELINE_REF}" "https://github.com/${PIPELINE_REPO}.git" "${SOURCE_DIR}"
  fi
  trap 'rm -rf "${SOURCE_DIR}"' EXIT
fi

copy() {
  local src="$1" dst="$2"
  mkdir -p "$(dirname "$dst")"
  cp "${SOURCE_DIR}/${src}" "$dst"
}

log "Copiando workflows e scripts..."
copy .github/workflows/security.yml .github/workflows/security.yml
copy .github/workflows/security-actions.yml .github/workflows/security-actions.yml
copy .github/scripts/semgrep_report.py .github/scripts/semgrep_report.py
copy .github/scripts/security-summary.py .github/scripts/security-summary.py
copy .github/scripts/security_suppressions.py .github/scripts/security_suppressions.py
copy .github/scripts/action_links.py .github/scripts/action_links.py
copy .github/eslint.security.config.cjs .github/eslint.security.config.cjs
copy .github/eslint-tools/package.json .github/eslint-tools/package.json
copy docs/security-action.html docs/security-action.html
touch docs/.nojekyll

if [ ! -f .github/security-suppressions.yml ]; then
  copy .github/security-suppressions.yml .github/security-suppressions.yml
fi

if [ ! -f .github/CODEOWNERS ]; then
  cat > .github/CODEOWNERS <<EOF
.github/security-suppressions.yml ${CODEOWNER}
.github/workflows/security.yml ${CODEOWNER}
.github/workflows/security-actions.yml ${CODEOWNER}
EOF
fi

if [ ! -f .github/dependabot.yml ]; then
  copy .github/dependabot.yml .github/dependabot.yml
fi

for entry in .github/eslint-tools/node_modules/ reports/; do
  if [ -f .gitignore ] && ! grep -qF "$entry" .gitignore; then
    echo "$entry" >> .gitignore
  elif [ ! -f .gitignore ]; then
    echo "$entry" > .gitignore
  fi
done

log "Pronto. Faça commit e push:"
echo "  git add .github docs .gitignore"
echo "  git commit -m 'chore: add Security Pipeline'"
echo "  git push"
