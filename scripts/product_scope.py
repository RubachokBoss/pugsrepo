"""The release product lives at the Git root; other workspace files are not inputs."""

from pathlib import Path
import subprocess


DIRECTORIES = (".github", "api", "cmd", "docs", "internal", "scripts", "security")
FILES = (".dockerignore", ".env.example", ".gitignore", "AI_USAGE.md", "CONTRIBUTIONS.md",
         "Dockerfile", "PROJECT.md", "README.md", "compose.yaml", "go.mod", "go.sum")
PATHS = (*DIRECTORIES, *FILES)
GO_PACKAGES = ("./cmd/...", "./internal/...")


def product_files(root, include_evidence=False):
    """Select tracked and new product files without traversing unrelated directories."""
    raw = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *PATHS],
        cwd=root)
    names = set(filter(None, raw.decode().split("\0")))
    return [Path(name) for name in sorted(names)
            if include_evidence or Path(name).parts[:2] != ("docs", "evidence")]


def product_history(root):
    git_root = Path(subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], cwd=root, text=True).strip()).resolve()
    if git_root != root.resolve():
        raise ValueError("Run checks from the product Git root")
    shallow = subprocess.check_output(
        ["git", "rev-parse", "--is-shallow-repository"], cwd=root, text=True).strip() == "true"
    count = int(subprocess.check_output(
        ["git", "rev-list", "--count", "--all", "--", *PATHS], cwd=root, text=True))
    if shallow or count == 0:
        raise ValueError("Secret scanning requires complete, non-empty product history")
    return {"scope": ".", "paths": list(PATHS), "shallow": False, "scoped_commits": count}
