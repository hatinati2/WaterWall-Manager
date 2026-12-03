# Repository security settings

This document separates security controls stored in the repository from
GitHub repository settings that must be enabled in the GitHub administration
interface.

## Controls already configured in the repository

- **Dependency graph:** GitHub's current documentation says it is permanently
  enabled for public repositories. However, the first live Dependency Review
  workflow run on this repository failed with
  `Dependency review is not supported on this repository. Please ensure that
  Dependency graph is enabled`. Treat the feature as not verified until the
  workflow succeeds after checking the repository's settings.
- **Dependabot version updates:** `.github/dependabot.yml` schedules weekly
  updates for backend pip dependencies, frontend npm dependencies and GitHub
  Actions.
- **Code scanning:** the CodeQL workflow analyzes GitHub Actions, Python and
  JavaScript/TypeScript on pull requests, pushes to `main`, manual dispatch
  and a weekly schedule.
- **Dependency Review:** `.github/workflows/dependency-review.yml` reviews
  dependency changes in pull requests targeting `main`. New dependencies
  with moderate, high or critical known vulnerabilities fail the job. The
  action is informational until its status check is required by branch
  protection.

## GitHub settings still requiring repository-admin access

Open [WaterWall-Manager repository settings](https://github.com/hatinati2/WaterWall-Manager/settings/security_analysis).

1. Under **Security / Advanced Security**, inspect **Dependency graph**.
   Although GitHub's documentation says this is permanently enabled for
   public repositories, the live Dependency Review action reported that the
   feature is unsupported for this repository. Resolve that discrepancy here
   and rerun the workflow until Dependency Review succeeds.
2. Enable **Dependabot alerts**. This turns on notifications for known
   vulnerabilities in the dependency graph.
3. Verify **Dependabot security updates**. Enable it when the control is
   available. GitHub notes that for public repositories the control may be
   disabled because the feature is already always enabled. This is separate
   from the existing weekly version-update configuration.
4. Save the settings and verify the Dependabot alerts page is accessible.

GitHub documents these as repository security-and-analysis settings that
require repository admin permission. The connected GitHub integration used
for this maintenance session does not expose the settings-write endpoints,
so this document does not claim that alerts or security updates have been
enabled.

## Protect the `main` branch

Open [main branch protection settings](https://github.com/hatinati2/WaterWall-Manager/settings/branches).

Create a branch protection rule for the exact branch name `main` with:

- Require a pull request before merging.
- Require the branch to be up to date before merging.
- Require the following successful status checks (select their exact names
  from GitHub's status-check picker after each workflow has run):
  - CI: `backend`, `frontend`, and `shell`.
  - CodeQL: `Analyze (actions)`, `Analyze (python)`, and
    `Analyze (javascript-typescript)`.
  - Dependency Review: `Dependency Review`.
- Do not allow force pushes.
- Do not allow branch deletion.
- Include administrators / do not allow bypassing the required rules, so the
  requirements apply to repository administrators as well.

No approval requirement is proposed: the project is operated by a single
administrator, and requiring another person's approval could make normal
maintenance impossible. The required checks still run for pull requests.

The branch-protection read endpoint returned HTTP 403 to the connected
integration during this session, and the repository ruleset list was empty.
Therefore the current branch-protection state could not be verified and no
claim is made that the rule above has been applied. The branch settings page
is the authoritative place to apply and verify it.

## Verification checklist

After applying the settings:

- [ ] Dependabot alerts are enabled.
- [ ] Dependabot security updates are enabled.
- [ ] `main` requires a pull request and the CI, CodeQL and Dependency Review
      status checks.
- [ ] Force pushes and branch deletion are blocked.
- [ ] Required rules also apply to administrators.

The dependency graph is not considered verified until the Dependency Review
workflow completes successfully.
