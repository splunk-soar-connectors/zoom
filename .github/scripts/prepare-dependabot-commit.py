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
import base64
import io
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


PATCH_NAME = "zoom-dependency-files.patch"
MAX_PATCH_BYTES = 16 * 1024 * 1024
TEXT_FILES = {"NOTICE", "release_notes/unreleased.md", "zoom.json"}
WHEEL_PATH = re.compile(r"wheels/(?:py[0-9]+|shared)/[a-zA-Z0-9][a-zA-Z0-9._+!-]*\.whl")
DEPENDENCY_KEYS = {"pip39_dependencies", "pip313_dependencies"}
COMMIT = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}
"""


def api(path, *args):
    return json.loads(subprocess.check_output(["gh", "api", "--method", "GET", path, *args]))


def generated_path(path):
    return path in TEXT_FILES or WHEEL_PATH.fullmatch(path) is not None


def read_patch(repository, artifact):
    if artifact["size_in_bytes"] > MAX_PATCH_BYTES:
        raise SystemExit("Generated artifact exceeds the patch size limit.")
    archive = subprocess.check_output(
        ["gh", "api", f"repos/{repository}/actions/artifacts/{int(artifact['id'])}/zip"]
    )
    with ZipFile(io.BytesIO(archive)) as bundle:
        entries = bundle.infolist()
        if (
            len(entries) != 1
            or entries[0].filename != PATCH_NAME
            or not 0 < entries[0].file_size <= MAX_PATCH_BYTES
        ):
            raise SystemExit("Expected one non-empty generated patch within the size limit.")
        return bundle.read(entries[0])


def file_changes(head, patch):
    # Apply to a disposable index so files from the PR never enter the worktree.
    with tempfile.TemporaryDirectory() as directory:
        env = os.environ | {"GIT_INDEX_FILE": str(Path(directory) / "index")}
        subprocess.run(["git", "read-tree", head], env=env, check=True)
        subprocess.run(
            ["git", "apply", "--cached", "--binary", "-"], env=env, input=patch, check=True
        )
        diff = subprocess.check_output(
            ["git", "diff", "--cached", "--raw", "--no-renames", "--no-abbrev", "-z", head], env=env
        )

    additions, deletions = [], []
    entries = diff.decode().split("\0")[:-1]
    total_bytes = 0
    for metadata, path in zip(entries[::2], entries[1::2]):
        old_mode, new_mode, old_blob, new_blob, operation = metadata[1:].split()
        if (
            not generated_path(path)
            or operation not in {"A", "M", "D"}
            or {old_mode, new_mode} - {"000000", "100644"}
            or (path in TEXT_FILES and operation != "M")
        ):
            raise SystemExit("Generated patch changes an unexpected path or file type.")

        if operation == "D":
            deletions.append({"path": path})
            continue

        total_bytes += int(subprocess.check_output(["git", "cat-file", "-s", new_blob]))
        if total_bytes > MAX_PATCH_BYTES:
            raise SystemExit("Generated files exceed the commit size limit.")
        contents = subprocess.check_output(["git", "cat-file", "blob", new_blob])
        if path == "zoom.json":
            previous = json.loads(subprocess.check_output(["git", "cat-file", "blob", old_blob]))
            updated = json.loads(contents)
            for key in DEPENDENCY_KEYS:
                previous.pop(key, None)
                updated.pop(key, None)
            if previous != updated:
                raise SystemExit("The patch changes connector metadata outside the wheel lists.")
        additions.append({"path": path, "contents": base64.b64encode(contents).decode("ascii")})

    if not additions and not deletions:
        raise SystemExit("The generated patch has no file changes.")
    return {"additions": additions, "deletions": deletions}


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    run = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["workflow_run"]
    branch, head = run["head_branch"], run["head_sha"]
    if not branch.startswith("dependabot/pip/") or not re.fullmatch(r"[a-f0-9]{40}", head):
        raise SystemExit("Expected a pip Dependabot branch and commit SHA.")

    workflow = api(f"repos/{repository}/actions/workflows/dependabot-package.yml")
    if run["workflow_id"] != workflow["id"]:
        raise SystemExit("Unexpected source workflow.")

    # The run can finish while Dependabot is rebasing or a maintainer is editing the PR.
    owner = repository.split("/", 1)[0]
    pulls = api(
        f"repos/{repository}/pulls",
        "-f",
        f"head={owner}:{branch}",
        "-f",
        "base=main",
        "-f",
        "state=open",
    )
    if len(pulls) != 1:
        print("The original PR head is no longer current.")
        return
    number = int(pulls[0]["number"])
    pr = api(f"repos/{repository}/pulls/{number}")
    if (
        pr["state"] != "open"
        or pr["head"]["sha"] != head
        or pr["head"]["ref"] != branch
        or pr["base"]["ref"] != "main"
    ):
        print("The original PR head is no longer current.")
        return
    if pr["user"]["login"] != "dependabot[bot]" or pr["head"]["repo"]["full_name"] != repository:
        raise SystemExit("Expected a Dependabot PR from this repository.")

    run_path = f"repos/{repository}/actions/runs/{int(run['id'])}"
    attempt = int(run["run_attempt"])
    artifacts = api(f"{run_path}/artifacts", "-f", f"name=zoom-dependency-files-{attempt}")[
        "artifacts"
    ]
    if not artifacts:
        print("The validation run did not produce a packaging patch.")
        return
    if len(artifacts) != 1 or artifacts[0]["expired"]:
        raise SystemExit("Expected one current artifact for this validation attempt.")

    jobs = api(f"{run_path}/attempts/{attempt}/jobs")["jobs"]
    validation = next((job for job in jobs if job["name"] == "Validate bundled dependencies"), None)
    steps = {step["name"]: step["conclusion"] for step in (validation or {}).get("steps", [])}
    if (
        steps.get("Install and smoke-test bundled wheels offline") != "success"
        or steps.get("Upload generated patch") != "success"
        or steps.get("Require generated files on the PR branch") != "failure"
    ):
        raise SystemExit(
            "The source run did not validate the patch and finish at the pending-commit check."
        )

    pages = api(f"repos/{repository}/pulls/{number}/files?per_page=100", "--paginate", "--slurp")
    files = [file for page in pages for file in page]
    paths = {
        path
        for file in files
        for path in (file["filename"], file.get("previous_filename", file["filename"]))
    }
    unrelated_paths = [path for path in paths - {"requirements.txt"} if not generated_path(path)]
    if len(files) != pr["changed_files"] or "requirements.txt" not in paths or unrelated_paths:
        raise SystemExit(
            "The PR must update requirements.txt and contain only dependency-related changes."
        )

    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", f"refs/pull/{number}/head"], check=True
    )
    if subprocess.check_output(["git", "rev-parse", "FETCH_HEAD"], text=True).strip() != head:
        print("The PR changed during validation. Its latest run will handle packaging.")
        return

    changes = file_changes(head, read_patch(repository, artifacts[0]))
    request = {
        "query": COMMIT,
        "variables": {
            "input": {
                "branch": {"repositoryNameWithOwner": repository, "branchName": branch},
                "expectedHeadOid": head,
                "message": {"headline": "chore(deps): refresh bundled files [dependabot skip]"},
                "fileChanges": changes,
            }
        },
    }
    Path(os.environ["RUNNER_TEMP"], "dependabot-commit.json").write_text(
        json.dumps(request), encoding="utf-8"
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write("ready=true\n")


if __name__ == "__main__":
    main()
