"""Check the tracked public tree from the repository root before running tests."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def tracked(*args):
    raw = subprocess.check_output(["git", "ls-files", "-z", *args])
    return {Path(name) for name in raw.decode().split("\0") if name}


if not __debug__:
    sys.exit("Python assertions must be enabled")

subprocess.run(["sha256sum", "--check", "scripts/import.sha256"], check=True)
files = tracked()
if tracked("--cached", "--ignored", "--exclude-per-directory=.gitignore"):
    sys.exit("Tracked file matches repository ignore rules")

# Never echo matching content into public CI logs.
sensitive = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[\w]{60,}|"
    rb"AKIA[A-Z0-9]{16}|sk-(?:proj-)?[\w-]{32,})\b|"
    rb"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\."
    rb"\d{1,3}\.\d{1,3}\b"
)
for path in sorted(files):
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Expected regular file at {path}")
    data = path.read_bytes()
    if b"\0" in data or sensitive.search(data):
        sys.exit(f"Review possible sensitive or binary content in {path}")
    if path.suffix == ".json":
        json.loads(data)

manifest = Path("evidence/manifests/source-import.json")
entries = json.loads(manifest.read_text())
for entry in entries:
    path = Path(entry["public_path"])
    if path not in files or hashlib.sha256(path.read_bytes()).hexdigest() != entry["public_sha256"]:
        sys.exit(f"Frozen import missing or changed at {path}")
print(f"Verified {len(entries)} imported files and screened {len(files)} tracked files")
