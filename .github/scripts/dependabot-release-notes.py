import re
import subprocess
from pathlib import Path


PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)==([a-zA-Z0-9][a-zA-Z0-9.!+_-]*)")
NOTES = Path("release_notes/unreleased.md")


def main():
    # The first parent of GitHub's PR merge commit is the current base branch.
    base_requirements = subprocess.check_output(["git", "show", "HEAD^1:requirements.txt"], text=True)
    base_lines = set(base_requirements.splitlines())
    notes = NOTES.read_text(encoding="utf-8").splitlines()
    additions = []

    for line in Path("requirements.txt").read_text(encoding="utf-8").splitlines():
        if line in base_lines or not line.strip() or line.lstrip().startswith("#"):
            continue
        pin = PIN.fullmatch(line.strip())
        if pin is None:
            raise SystemExit(f"Expected a pinned dependency in requirements.txt, got {line!r}")
        name, version = pin.groups()
        note = f"* Updated the bundled {name} dependency to {version}."
        if note not in notes:
            additions.append(note)

    if additions:
        if notes == ["**Unreleased**"]:
            notes.append("")
        NOTES.write_text("\n".join(notes + additions) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
