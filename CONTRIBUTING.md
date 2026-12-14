# Contributing

For more information about contributing to Splunk SOAR Apps please take a look at our app [Contribution Guide](https://github.com/splunk-soar-connectors/.github/blob/main/.github/CONTRIBUTING.md)!

## Dependabot pilot

Dependabot opens weekly PRs for the runtime dependencies in `requirements.txt`.
When the PR needs updates to its bundled dependencies or release notes, the **Dependabot package** workflow uploads a `zoom-dependency-files` patch for the maintainer to apply. Download and unpack it, then check out the PR
branch and apply `zoom-dependency-files.patch` with `git apply --index`.
Review the staged changes, commit them with `chore(deps): refresh bundled files [dependabot skip]`,
and push to the PR branch.
If Dependabot rebases and overwrites that commit, use the artifact from the latest run.

After **Validate bundled dependencies** passes, merge the PR manually.
Preserve the `fix(deps):` commit from Dependabot or use that prefix in the squash
commit title so semantic-release creates a connector patch release. Review major
dependency upgrades for compatibility before merging.
