#!/usr/bin/env python3
"""Exercise actual Cargo rebuilds after a branch ref changes and archive builds."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def run(cwd, *args, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


with tempfile.TemporaryDirectory(prefix="axis-provenance-") as temporary:
    root = Path(temporary)
    project = root / "repo"
    (project / "src").mkdir(parents=True)
    (project / "Cargo.toml").write_text('[package]\nname="axis-provenance-check"\nversion="0.0.0"\nedition="2021"\n')
    (project / "src/main.rs").write_text('fn main() { println!("{}", env!("AXIS_GIT_COMMIT")); }\n')
    shutil.copyfile(ROOT / "build.rs", project / "build.rs")
    env = dict(os.environ)
    env.pop("AXIS_GIT_COMMIT", None)
    run(project, "git", "init", "-q")
    run(project, "git", "add", ".")
    def commit(message):
        run(project, "git", "-c", "user.name=Selman Vural", "-c", "user.email=vuralselman00@gmail.com", "commit", "-qm", message)
        return run(project, "git", "rev-parse", "HEAD")
    def built(directory, build_env=env):
        return run(directory, "cargo", "run", "--quiet", "--offline", env=build_env)
    first = commit("provenance fixture initial")
    assert built(project) == first
    (project / "marker").write_text("second source snapshot\n")
    run(project, "git", "add", "marker")
    second = commit("provenance fixture branch ref advances")
    assert first != second and built(project) == second
    print("PASS: branch ref update refreshes the embedded commit")
    run(project, "git", "pack-refs", "--all")
    assert built(project) == second
    print("PASS: packed refs retain the correct commit")
    archive = root / "archive"
    shutil.copytree(project, archive, ignore=shutil.ignore_patterns(".git", "target"))
    assert built(archive) == "source-tree-without-git-metadata"
    archive_env = dict(env, AXIS_GIT_COMMIT=second)
    assert built(archive, archive_env) == second
    print("PASS: source archive is labeled honestly; explicit source revision is honored")
