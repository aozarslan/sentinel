#!/usr/bin/env python3
"""Clone every repo under a GitHub account/org and run gitleaks over full history.

Produces reports/SUMMARY.md with masked secret values only (never raw secrets).
Requires: gh (authenticated), git, gitleaks.

Usage:
    python3 scan_all_repos.py <github-owner> [--workdir DIR]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def list_repos(owner: str) -> list[str]:
    out = subprocess.run(
        ["gh", "repo", "list", owner, "--limit", "500",
         "--json", "name,defaultBranchRef"],
        capture_output=True, text=True, check=True,
    ).stdout
    repos = json.loads(out)
    return [r["name"] for r in repos if r["defaultBranchRef"] and r["defaultBranchRef"].get("name")]


def clone(owner: str, name: str, dest: Path) -> bool:
    if dest.exists():
        return True
    result = subprocess.run(
        ["git", "clone", "--quiet", f"https://github.com/{owner}/{name}.git", str(dest)],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        print(f"clone failed for {name}: {result.stderr}", file=sys.stderr)
        return False
    return True


def mask(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:3] + "*" * (len(secret) - 6) + secret[-3:]


def scan(repo_dir: Path, report_path: Path) -> int:
    result = subprocess.run(
        ["gitleaks", "detect", "--source", str(repo_dir),
         "--report-format", "json", "--report-path", str(report_path),
         "--log-opts=--all", "--no-banner", "-v"],
        capture_output=True, text=True,
    )
    return result.returncode


def summarize(repo_name: str, report_path: Path) -> list[dict]:
    if not report_path.exists() or report_path.stat().st_size == 0:
        return []
    try:
        data = json.loads(report_path.read_text())
    except json.JSONDecodeError:
        return []
    return [{
        "repo": repo_name,
        "rule": f.get("RuleID", "unknown"),
        "file": f.get("File", "unknown"),
        "line": f.get("StartLine", ""),
        "commit": (f.get("Commit") or "")[:12],
        "date": f.get("Date", ""),
        "author": f.get("Author", ""),
        "email": f.get("Email", ""),
        "masked_secret": mask(f.get("Secret", "")),
    } for f in data]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("owner")
    parser.add_argument("--workdir", default="./sentinel-scan-work")
    args = parser.parse_args()

    workdir = Path(args.workdir)
    repos_dir = workdir / "repos"
    reports_dir = workdir / "reports"
    repos_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    repo_names = list_repos(args.owner)
    all_findings = []
    status_rows = []

    for name in repo_names:
        dest = repos_dir / name
        print(f"[{name}] cloning...", file=sys.stderr)
        if not clone(args.owner, name, dest):
            status_rows.append((name, "CLONE FAILED", 0))
            continue
        print(f"[{name}] scanning...", file=sys.stderr)
        report_path = reports_dir / f"{name}.json"
        scan(dest, report_path)
        findings = summarize(name, report_path)
        all_findings.extend(findings)
        status_rows.append((name, "TEMIZ" if not findings else f"{len(findings)} BULGU", len(findings)))

    lines = ["# Sentinel Gitleaks Full-History Scan Report", "",
             f"Taranan repo: {len(repo_names)}  |  Toplam bulgu: {len(all_findings)}", "",
             "| Repo | Durum |", "|---|---|"]
    for name, status, _ in status_rows:
        lines.append(f"| {name} | {status} |")

    if all_findings:
        lines += ["", "## Detaylı bulgular (secret değerleri maskelenmiştir)", "",
                  "| Repo | Kural | Dosya:Satır | Commit | Tarih | Yazar | Maskeli Değer |",
                  "|---|---|---|---|---|---|---|"]
        for f in all_findings:
            lines.append(
                f"| {f['repo']} | {f['rule']} | {f['file']}:{f['line']} | {f['commit']} | "
                f"{f['date']} | {f['author']} ({f['email']}) | `{f['masked_secret']}` |"
            )

    (reports_dir / "SUMMARY.md").write_text("\n".join(lines))
    print(f"Report: {reports_dir / 'SUMMARY.md'}")


if __name__ == "__main__":
    main()
