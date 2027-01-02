"""Validate action input and the detached Git HEAD without invoking target Git."""
import os
from pathlib import Path
import re
import stat
import sys


def validate():
    sha = os.environ["ASSURANCE_TARGET_SHA"]
    label = os.environ["ASSURANCE_REPOSITORY_LABEL"]
    rel = os.environ["ASSURANCE_TARGET_PATH"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("require exact SHA-1")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}/[A-Za-z0-9_.-]{1,100}", label):
        raise ValueError("require owner/repository label")
    if not rel or len(rel) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in rel):
        raise ValueError("invalid target path")
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts or "\\" in rel:
        raise ValueError("target must be workspace-relative")
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    target = workspace / path
    if not workspace.is_dir() or not runner_temp.is_dir():
        raise ValueError("missing directories")
    if target.resolve(strict=True) != target or not target.is_dir():
        raise ValueError("target must be canonical and non-symlink")
    if not target.is_relative_to(workspace):
        raise ValueError("target outside workspace")
    if runner_temp.is_relative_to(workspace):
        raise ValueError("scratch must be outside workspace")
    git = target / ".git"
    if git.is_symlink() or not git.is_dir():
        raise ValueError("require ordinary independent checkout")
    head = git / "HEAD"
    # Bounded read of the ordinary detached HEAD. Do not load target Git config
    # before the verifier's own repository-layout and config preflight.
    fd = os.open(head, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("require ordinary HEAD")
        if f.read(42) != (sha + "\n").encode("ascii"):
            raise ValueError("HEAD is not the expected detached revision")
    return target


if __name__ == "__main__":
    try:
        target = validate()
    except (KeyError, ValueError, OSError, RuntimeError):
        print("assurance: invalid input, checkout, or detached revision", file=sys.stderr)
        sys.exit(2)
    print(target)
