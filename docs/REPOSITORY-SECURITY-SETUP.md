# Repository security settings

This document separates security controls stored in the repository from
GitHub repository settings that must be enabled in the GitHub administration
interface.

## Controls already configured in the repository

- **Dependency graph:** GitHub documents that this feature is not enabled by
  default, including for public repositories. The first live Dependency
  Review run failed with `Dependency review is not supported on this
  repository. Please ensure that Dependency graph is enabled`, which is
  consistent with the graph being disabled or unavailable. Enable it in the
  repository settings, then rerun the workflow to verify the integration.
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

1. Under **Security / Advanced Security**, enable **Dependency graph**.
   GitHub documents that it is not enabled by default, even for public
   repositories. Dependency Review requires this graph to be enabled.
2. Enable **Dependabot alerts**. Alerts require the dependency graph and
   notify maintainers when known vulnerable dependencies are detected.
3. Enable **Dependabot security updates**. This is separate from the
   existing weekly version-update configuration in `.github/dependabot.yml`;
   security updates open pull requests to fix dependencies with available
   patches.
4. Save the settings, then rerun the failed Dependency Review workflow and
   verify that the action completes successfully.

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

Verification on 2026-12-14 found that the repository's `main`
branch reports `protected=false` from the branch metadata endpoint. The
detailed branch-protection endpoint returned HTTP 403 to the connected
integration, and the repository ruleset list was empty. Therefore branch
protection is not currently enabled on `main`; the detailed rule state
cannot be read by this integration.

The repository metadata response did not expose a `security_and_analysis`
status, and the connected integration could not read the repository's
vulnerability-alerts or automated-security-fixes endpoints. The prior
Dependency Review run failed with the missing/unavailable Dependency Graph
prerequisite. Dependency Graph, Dependabot alerts and Dependabot security
updates therefore remain unverified and must not be reported as enabled.

The connected integration cannot write these repository-administration
settings. Apply them in the GitHub settings pages above, then verify the
result there and rerun Dependency Review. No claim is made that the rules
or security toggles have been applied.

## Verification checklist

After applying the settings:

- [ ] Dependency graph is enabled.
- [ ] Dependabot alerts are enabled.
- [ ] Dependabot security updates are enabled.
- [ ] `main` requires a pull request and the CI, CodeQL and Dependency Review
      status checks.
- [ ] Force pushes and branch deletion are blocked.
- [ ] Required rules also apply to administrators.

The dependency graph is not considered verified until the Dependency Review
workflow completes successfully.
