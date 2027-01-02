#!/usr/bin/env python3
"""Exercise the actual composite scripts against synthetic local Git checkouts."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "actions/static-assurance"
PIN = "a7b90e8cab4b1c007494d0f2b06a9925e949a31b"


def invoke(args, code=0, **kwargs):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, **kwargs)
    if result.returncode != code:
        raise AssertionError(f"{args[0]}: exit={result.returncode}, expected={code}\n{result.stdout}\n{result.stderr}")
    return result


def git(root, *args):
    return invoke(["git", "-C", root, *args]).stdout.strip()


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def make_repo(repo):
    repo.mkdir()
    git(repo, "init", "--quiet", "-b", "main")
    git(repo, "config", "user.name", "Synthetic fixture")
    git(repo, "config", "user.email", "fixture@example.invalid")
    write(repo, "README.md", "# Fixture\n")
    write(repo, "CONTRIBUTING.md", "# Guide\n")
    write(repo, "SECURITY.md", "# Policy\n")
    write(repo, ".github/CODEOWNERS", "* @example-org/core\n")
    write(repo, "Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
    write(repo, "Cargo.lock", "version = 3\n")
    write(repo, ".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n")
    write(repo, ".github/workflows/ci.yml", "name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@1111111111111111111111111111111111111111\n        with:\n          persist-credentials: false\n      - run: cargo test --workspace\n")
    # Target code must never execute, including build.rs and workflow commands.
    write(repo, "build.rs", "fn main() { panic!(\"DO NOT EXECUTE TARGET\"); }\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "clean")
    clean = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "--quiet", "--detach", clean)
    return clean


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path)
    parser.add_argument("--prepare-fixture", type=Path, help="create a new synthetic detached checkout and emit sha=<commit>")
    parser.add_argument("--full-action", action="store_true", help="also fetch/build the exact pin and run the actual composite entrypoint")
    args = parser.parse_args()
    if args.prepare_fixture:
        if args.verifier or args.full_action:
            parser.error("--prepare-fixture must be used alone")
        print("sha=" + make_repo(args.prepare_fixture.resolve()))
        return
    if not args.verifier:
        parser.error("--verifier is required unless preparing a fixture")
    binary = args.verifier.resolve(strict=True)
    verifier_root = binary.parent.parent.parent
    assert binary == verifier_root / "target/debug/vorhem-assurance"
    assert git(verifier_root, "rev-parse", "HEAD") == PIN
    assert git(verifier_root, "status", "--porcelain") == ""
    assert invoke([binary, "version"]).stdout.splitlines()[0] == "vorhem-assurance 0.1.0-alpha.28"
    print("VERIFIER", hashlib.sha256(binary.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="assurance-action-test-") as tmp:
        base = Path(tmp)
        workspace = base / "workspace"
        workspace.mkdir()
        runner = base / "runner"
        runner.mkdir()
        repo = workspace / "consumer"
        clean = make_repo(repo)
        env = dict(os.environ, GITHUB_WORKSPACE=str(workspace), RUNNER_TEMP=str(runner),
                   ASSURANCE_TARGET_PATH="consumer", ASSURANCE_TARGET_SHA=clean,
                   ASSURANCE_REPOSITORY_LABEL="example-org/fixture")
        counter = 0

        def gate(code, changes=None, verifier=binary):
            nonlocal counter
            counter += 1
            out = runner / f"out{counter}"
            out.mkdir(mode=0o700)
            e = dict(env, **(changes or {}))
            res = invoke(["bash", SCRIPTS / "gate.sh", verifier, out], code, env=e, cwd=runner)
            assert "DO NOT EXECUTE TARGET" not in res.stdout + res.stderr
            assert str(repo) not in res.stdout + res.stderr
            return res, out

        res, out = gate(0)
        assert "scan exit=0" in res.stdout and "verify-source exit=0" in res.stdout
        assert (out / "report.json").is_file()
        assert git(repo, "status", "--porcelain") == ""
        print("PASS clean exact target, no execution or writes")
        # A different committed target is adverse despite a valid earlier SHA/report.
        (repo / "SECURITY.md").unlink()
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "adverse")
        adverse = git(repo, "rev-parse", "HEAD")
        gate(1, {"ASSURANCE_TARGET_SHA": adverse})
        gate(2)
        write(repo, "SECURITY.md", "uncommitted repair\n")
        gate(1, {"ASSURANCE_TARGET_SHA": adverse})
        print("PASS adverse, stale checkout, dirty repair cannot change result")
        git(repo, "reset", "--hard", clean)
        git(repo, "checkout", "--quiet", "-b", "attached")
        gate(2)
        git(repo, "checkout", "--quiet", "--detach", clean)
        # Protected input and paths. Even a valid other checkout cannot escape workspace.
        (workspace / "linked").symlink_to(repo, target_is_directory=True)
        for changed in [
            {"ASSURANCE_TARGET_PATH": "linked"},
            {"ASSURANCE_TARGET_PATH": "../workspace/consumer"},
            {"ASSURANCE_TARGET_PATH": str(repo)},
            {"ASSURANCE_TARGET_PATH": "missing"},
            {"ASSURANCE_TARGET_SHA": clean[:7]},
            {"ASSURANCE_TARGET_SHA": "a" * 39 + ";"},
            {"ASSURANCE_REPOSITORY_LABEL": "a/b;echo injected"},
            {"RUNNER_TEMP": str(repo)},
        ]:
            gate(2, changed)
        stale = runner / "stale-output"
        stale.mkdir()
        write(stale, "report.json", "previous output")
        invoke(["bash", SCRIPTS / "gate.sh", binary, stale], 2, env=env, cwd=runner)
        assert (stale / "report.json").read_text() == "previous output"
        head = repo / ".git/HEAD"
        head_value = head.read_bytes()
        head.write_bytes(head_value + b"x")
        gate(2)
        head.write_bytes(head_value)
        head.unlink()
        head_target = runner / "head-target"
        head_target.write_bytes(head_value)
        head.symlink_to(head_target)
        gate(2)
        head.unlink()
        head.write_bytes(head_value)
        print("PASS detached, path traversal/symlink, SHA, label, scratch, stale output and HEAD layout (12 denials)")
        # The public entrypoint rejects malformed input before network access
        # and cleans fresh scratch after an intentionally failed tool fetch.
        before = set(runner.iterdir())
        invoke(["bash", SCRIPTS / "run.sh"], 2,
               env=dict(env, ASSURANCE_TARGET_SHA=clean[:7]), cwd=runner)
        assert set(runner.iterdir()) == before
        fault_bin = base / "fault-bin"
        fault_bin.mkdir()
        write(fault_bin, "git", "#!/bin/sh\necho PRIVATE_FIXTURE_LOG >&2\nexit 64\n")
        (fault_bin / "git").chmod(0o700)
        failed = invoke(["bash", SCRIPTS / "run.sh"], 2,
                        env=dict(env, PATH=str(fault_bin) + os.pathsep + env["PATH"]), cwd=runner)
        assert "pinned verifier fetch failed" in failed.stderr
        assert "PRIVATE_FIXTURE_LOG" not in failed.stdout + failed.stderr
        assert set(runner.iterdir()) == before
        print("PASS public entrypoint preflight/fetch-failure cleanup and log isolation")
        # Use actual report/source verification to test incomplete, tampered and stale report,
        # exercising the exact gate with a synthetic fault-injection shim. The public action has
        # no supplied binary input and cannot select this shim.
        old = out / "report.json"
        report_path = runner / "fixture-report.json"
        report_path.write_bytes(old.read_bytes())
        shim = runner / "fault-verifier"
        shim.write_text("#!/bin/bash\nif [[ $1 == scan ]]; then cat \"$FIXTURE_REPORT\"; exit \"$FIXTURE_RC\"; fi\nexec \"$REAL_VERIFIER\" \"$@\"\n")
        shim.chmod(0o700)
        fault = {"FIXTURE_REPORT": str(report_path), "FIXTURE_RC": "3", "REAL_VERIFIER": str(binary)}
        gate(3, fault, shim)
        tampered = old.read_text().replace('"manifest_digest": "', '"manifest_digest": "0', 1)
        report_path.write_text(tampered)
        gate(4, dict(fault, FIXTURE_RC="0"), shim)
        report_path.write_bytes(old.read_bytes())
        git(repo, "reset", "--hard", adverse)
        gate(4, dict(fault, FIXTURE_RC="0", ASSURANCE_TARGET_SHA=adverse), shim)
        git(repo, "reset", "--hard", clean)
        # Source verification must not admit a malformed repository config.
        git(repo, "config", "include.path", "/nonexistent/assurance-fixture")
        # The real CLI refuses includes; 3 is the documented incomplete result.
        gate(3)
        git(repo, "config", "--unset", "include.path")
        print("PASS limited, tampered, stale report, unsafe config; no false PASS")
        if args.full_action:
            before = set(runner.iterdir())
            res = invoke(["bash", SCRIPTS / "run.sh"], 0, env=env, cwd=runner)
            assert "scan exit=0" in res.stdout
            assert set(runner.iterdir()) == before, "action scratch leaked"
            print("PASS full source-pinned fetch/build/scan/verify/cleanup; hosted Actions NOT RUN")
        else:
            print("Full source fetch/build entrypoint NOT RUN; hosted Actions NOT RUN")


if __name__ == "__main__":
    main()
