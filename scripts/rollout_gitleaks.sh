#!/usr/bin/env bash
# Adds/updates .github/workflows/gitleaks.yml in every non-empty repo under an owner
# and pushes directly to the default branch. Run only after reviewing templates/gitleaks-workflow.yml.
#
# Usage: ./rollout_gitleaks.sh <owner> [workdir]
set -euo pipefail

OWNER="${1:?usage: rollout_gitleaks.sh <owner> [workdir]}"
WORKDIR="${2:-./sentinel-scan-work}"
TEMPLATE="$(dirname "$0")/../templates/gitleaks-workflow.yml"
REPOS_DIR="$WORKDIR/repos"

mkdir -p "$REPOS_DIR"

mapfile -t REPOS < <(gh repo list "$OWNER" --limit 500 --json name,defaultBranchRef \
  --jq '.[] | select(.defaultBranchRef.name != "") | .name')

for repo in "${REPOS[@]}"; do
  dest="$REPOS_DIR/$repo"
  if [[ ! -d "$dest" ]]; then
    git clone --quiet "https://github.com/$OWNER/$repo.git" "$dest"
  fi
  mkdir -p "$dest/.github/workflows"
  cp "$TEMPLATE" "$dest/.github/workflows/gitleaks.yml"
  (
    cd "$dest"
    if git diff --quiet -- .github/workflows/gitleaks.yml 2>/dev/null && \
       git log -1 --format=%H -- .github/workflows/gitleaks.yml >/dev/null 2>&1; then
      echo "[$repo] no changes, skipping"
    else
      git add .github/workflows/gitleaks.yml
      if git diff --staged --quiet; then
        echo "[$repo] already up to date"
      else
        git commit -m "ci: add gitleaks secret scanning workflow"
        git push
        echo "[$repo] pushed gitleaks workflow"
      fi
    fi
  )
done
