"""Reject ambient Cargo configuration before building the pinned verifier.

Cargo discovers configuration from cwd and its ancestors, plus CARGO_HOME.
See https://doc.rust-lang.org/cargo/reference/config.html#hierarchical-structure.
Only inspect filesystem layout; never load or execute any discovered config.
"""
import os
from pathlib import Path
import stat
import sys


def exists_without_following(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def require_private_directory(path, workspace):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("noncanonical directory")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("require private owned directory")
    if path.is_relative_to(workspace):
        raise ValueError("directory inside target workspace")


def reject_config(directory):
    for name in ("config", "config.toml"):
        if exists_without_following(directory / name) is not None:
            raise ValueError("ambient Cargo config")


def validate(cwd, cargo_home, workspace):
    workspace = workspace.resolve(strict=True)
    require_private_directory(cwd, workspace)
    require_private_directory(cargo_home, workspace)
    if any(cwd.iterdir()):
        raise ValueError("nonempty Cargo working directory")
    for ancestor in (cwd, *cwd.parents):
        directory = ancestor / ".cargo"
        info = exists_without_following(directory)
        if info is None:
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("nonordinary Cargo config directory")
        reject_config(directory)
    reject_config(cargo_home)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 4:
            raise ValueError("invalid invocation")
        validate(*(Path(x) for x in sys.argv[1:]))
    except (ValueError, OSError, RuntimeError):
        print("assurance: unsafe Cargo configuration context", file=sys.stderr)
        sys.exit(2)
