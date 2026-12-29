# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import re
import subprocess
import sys
from pathlib import Path


PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)==([a-zA-Z0-9][a-zA-Z0-9.!+_-]*)")
NOTES = Path("release_notes/unreleased.md")


def main():
    base_commit = sys.argv[1]
    base_requirements = subprocess.check_output(
        ["git", "show", f"{base_commit}:requirements.txt"], text=True
    )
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
