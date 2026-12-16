# Contributing

For more information about contributing to Splunk SOAR Apps please take a look at our app [Contribution Guide](https://github.com/splunk-soar-connectors/.github/blob/main/.github/CONTRIBUTING.md)!

## Dependabot pilot

Dependabot opens weekly PRs for the runtime dependencies in `requirements.txt`.
The **Dependabot package** workflow prepares and tests the bundled changes. When
the PR needs a packaging commit, the **Dependabot packaging commit** workflow
commits the generated files to the PR branch. The first check reports that the
commit is pending. CI runs again on the updated PR, including after a Dependabot
rebase.

Review the full diff and merge manually after **Validate bundled dependencies** passes.
Preserve the `fix(deps):` commit from Dependabot or use that prefix in the squash
commit title so semantic-release creates a connector patch release. Review major
dependency upgrades for compatibility before merging.

### Enable packaging commits

Install a GitHub App on the Zoom repository with repository **Contents: Read and
write** permission. In **Settings → Secrets and variables → Actions**, set the
`DEPENDABOT_PACKAGING_APP_CLIENT_ID` variable to the App's client ID and store its
private key in the `DEPENDABOT_PACKAGING_APP_PRIVATE_KEY` secret. The App commits
to Dependabot PR branches using an installation token scoped to this repository.

If the App is unavailable, download the `zoom-dependency-files-<attempt>` artifact
from the latest run for the current PR head. Unpack it and apply
`zoom-dependency-files.patch` with `git apply --index` on that branch. Review the
staged files, then commit with `chore(deps): refresh bundled files [dependabot skip]`
and push. The marker lets Dependabot regenerate the commit after a rebase.
