#!/usr/bin/env python3
"""Exercise the inert reference's exact gating shell on isolated synthetic Git repos."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target/debug/vorhem-assurance"
WORKFLOW = Path(__file__).with_name("github-actions-reference.yml")
MARKER = "      - name: Check expected target revision and gate actual CLI outcome\n"


def run(args, expected=0, **kwargs):
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True, **kwargs)
    if p.returncode != expected:
        raise AssertionError(f"{args[0]} exit={p.returncode}, expected={expected}\n{p.stdout}\n{p.stderr}")
    return p


def git(repo, *args):
    return run(["git", "-C", repo, *args]).stdout.strip()


def write(repo, path, content):
    p = repo / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def scan(repo, sha, expected, out, fmt="json"):
    r = run([BIN, "scan", "--repo", repo, "--commit", sha,
             "--repository", "example-org/fixture", "--format", fmt], expected)
    out.write_text(r.stdout, encoding="utf-8")
    return json.loads(r.stdout) if fmt == "json" else r.stdout


def verify(out, expected, repo=None):
    args = [BIN, "verify-report", "--report", out] if repo is None else [
        BIN, "verify-source", "--repo", repo, "--report", out]
    return run(args, expected)


def actual_gate(repo_root, sha, expected):
    # Extract only the known final step's literal Bash body, not a general YAML parser.
    _, step = WORKFLOW.read_text(encoding="utf-8").split(MARKER)
    _, block = step.split("        run: |\n")
    body = "\n".join(line[10:] for line in block.splitlines() if line.startswith("          ")) + "\n"
    env = os.environ.copy()
    env.update(GITHUB_WORKSPACE=str(repo_root), RUNNER_TEMP=str(repo_root / "tmp"),
               EXPECTED_SHA=sha, REPOSITORY_LABEL="example-org/fixture")
    return run(["bash", "-c", body], expected, env=env)


def expected_subject(report_path, sha, expected):
    # Mirrors the exact JSON subject check in the example.
    prog = 'import json,sys; p=json.load(open(sys.argv[1],encoding="utf-8")); sys.exit(0 if p["subject"]["commit_sha"]==sys.argv[2] else 1)'
    run([sys.executable, "-c", prog, report_path, sha], expected)



def quickstart_preparation_failure(lobby):
    # Assert the actual copyable quickstart blocks stop after failed preparation.
    guide = (ROOT / "docs/developer-quickstart.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```bash\n(.*?)\n```", guide, flags=re.S)
    assert len(blocks) >= 5
    for body in blocks:
        run(["bash", "-n"], input=body)
    assert blocks[0].startswith("set -euo pipefail\n")
    fake_bin = lobby / "fault-injection"
    fake_bin.mkdir()
    fake_git = fake_bin / "git"
    fake_git.write_text("#!/bin/sh\nexit 64\n", encoding="utf-8")
    fake_git.chmod(0o700)
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
    checked = run(["bash", "-c", blocks[0] + "\nprintf SHOULD_NOT_REACH"], 64,
                  env=env, cwd=lobby)
    assert "SHOULD_NOT_REACH" not in checked.stdout
    print("PASS quickstart: failed clone stops before stale binary/build; Bash syntax valid")


def main():
    if not BIN.is_file():
        raise SystemExit("Build the pinned workspace first (see developer quickstart).")
    with tempfile.TemporaryDirectory(prefix="assurance-reference-") as tmp:
        lobby = Path(tmp)
        (lobby / "tmp").mkdir()
        (lobby / "assurance-core").symlink_to(ROOT, target_is_directory=True)
        repo = lobby / "consumer"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.name", "Synthetic fixture")
        git(repo, "config", "user.email", "fixture@example.invalid")
        write(repo, "README.md", "# Fixture\n")
        write(repo, "CONTRIBUTING.md", "# Guide\n")
        write(repo, "SECURITY.md", "# Policy\n")
        write(repo, ".github/CODEOWNERS", "* @example-org/core\n")
        write(repo, "Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
        write(repo, "Cargo.lock", "# lockfile\nversion = 3\n")
        write(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n")
        write(repo, ".github/workflows/ci.yml", "name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@1111111111111111111111111111111111111111\n        with:\n          persist-credentials: false\n      - run: cargo test --workspace\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "Synthetic clean fixture")
        clean = git(repo, "rev-parse", "HEAD")
        report = lobby / "clean.json"
        scan(repo, clean, 0, report)
        verify(report, 0)
        verify(report, 0, repo)
        expected_subject(report, clean, 0)
        assert "# Vorhem Assurance Report" in scan(repo, clean, 0, lobby / "report.md", "markdown")
        actual_gate(lobby, clean, 0)
        print("PASS clean: scan=0 report=0 source=0 markdown=0 gate=0")

        (repo / "SECURITY.md").unlink()
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "Synthetic adverse fixture")
        adverse = git(repo, "rev-parse", "HEAD")
        adverse_report = lobby / "adverse.json"
        scan(repo, adverse, 1, adverse_report)
        verify(adverse_report, 0)
        verify(adverse_report, 0, repo)
        actual_gate(lobby, adverse, 1)
        print("PASS adverse: scan=1 report=0 source=0 gate=1")

        # A valid old report and source can verify, yet must fail the intended revision comparison.
        verify(report, 0, repo)
        expected_subject(report, adverse, 1)
        actual_gate(lobby, clean, 1)  # checkout mismatch prior to scan
        print("PASS stale: old source=0 expected SHA mismatch=1 gate=1")

        tampered = lobby / "tampered.json"
        data = json.loads(report.read_text())
        data["assessment"]["manifest_digest"] = "0" * 64
        tampered.write_text(json.dumps(data), encoding="utf-8")
        verify(tampered, 4)
        verify(tampered, 4, repo)
        print("PASS tampered: report=4 source=4")

        absent = lobby / "incomplete.json"
        data = scan(repo, "e" * 40, 3, absent)
        verify(absent, 0)
        verify(absent, 3, repo)
        assert data["assessment"]["status"].lower() == "incomplete"
        print("PASS missing commit: scan=3 report=0 source=3")

        # Dirty working tree is not used for immutable-source verification.
        write(repo, "SECURITY.md", "# Uncommitted repair\n")
        verify(adverse_report, 0, repo)
        actual_gate(lobby, adverse, 1)
        print("PASS dirty repair: source=0 gate=1")

        quickstart_preparation_failure(lobby)
        print("7/7 synthetic reference and quickstart scenarios PASS; hosted Actions NOT RUN")


if __name__ == "__main__":
    main()
