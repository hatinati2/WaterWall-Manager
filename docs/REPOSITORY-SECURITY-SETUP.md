# Repository security settings

This document distinguishes security workflows stored in the repository from GitHub settings configured through repository administration.

**Status last checked:** 14 December 2026  
**Repository:** [hatinati2/WaterWall-Manager](https://github.com/hatinati2/WaterWall-Manager)

## 1. Controls configured in the repository

- **CI:** backend, frontend, shell, and uninstall-integration jobs run through GitHub Actions.
- **Code scanning:** the CodeQL workflow analyzes Python, JavaScript/TypeScript, and GitHub Actions.
- **Dependabot version updates:** `.github/dependabot.yml` schedules weekly updates for backend pip dependencies, frontend npm dependencies, and GitHub Actions.
- **Dependency Review:** `.github/workflows/dependency-review.yml` is configured for Pull Requests to `main` and is intended to fail on newly introduced moderate-or-higher dependency vulnerabilities. Its initial live run failed because the Dependency Graph prerequisite was unavailable. A subsequent run completed successfully on PR #224 (run [49175258211](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49175258211)) on 14 December 2026. This confirms that the workflow can execute successfully for that PR; it is not yet a required status check.

A configured workflow is not proof that its prerequisites are enabled or that it has completed successfully.

## 2. Current `main` Ruleset — verified

The repository Ruleset named `main` was read directly from the GitHub Rulesets API on 14 December 2026.

- **Ruleset ID:** `29435449`
- **Enforcement:** `active`
- **Target:** exactly `refs/heads/main`
- **Bypass list:** empty
- **Require a pull request before merging:** enabled
- **Required approving reviews:** `0`
- **Prevent branch deletion:** enabled
- **Block force pushes / non-fast-forward updates:** enabled
- **Allowed merge methods:** merge commit, squash, and rebase

The zero-approval setting is intentional for the current single-administrator operating model. Requiring another human approval could prevent the sole administrator from merging routine maintenance Pull Requests. This does not remove the Pull Request requirement.

### Required status checks — deferred until final project close-out

The Ruleset contains a required-status-check rule, but its required-check list is currently empty:

- **Required status checks:** none
- **Require branches to be up to date:** disabled

Therefore, PR-based changes and basic branch lifecycle protection are active, but successful CI and CodeQL jobs are **not yet mandatory merge conditions**.

The following job names were present and successful in the post-merge CI and CodeQL runs for `main` commit `c90a5793341467397b8542aa6fed4d55c39742e9`:

**CI**
- `backend`
- `frontend`
- `shell`
- `uninstall-integration`

**CodeQL**
- `Analyze (actions)`
- `Analyze (javascript-typescript)`
- `Analyze (python)`

This configuration work is intentionally postponed until final project close-out, after product testing, regression/stability testing, the planned non-production acceptance review, and beginner usability testing have been assessed. It is not a blocker for the current product-testing phase.

When resumed, select exact names from GitHub's actual required-check picker; do not add a name GitHub does not offer. Consider `Dependency Review` only after its prerequisite and a fresh successful run are verified. Strict up-to-date enforcement is also deferred to that same final review.

References:
- [Latest verified post-merge CI run](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49175851342)
- [Latest verified post-merge CodeQL run](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49175851341)
- [Edit repository Rulesets](https://github.com/hatinati2/WaterWall-Manager/settings/rules)

## 3. Dependency Graph and Dependabot settings

The Dependency Review workflow completed successfully on PR #224 on 14 December 2026. This is functional evidence that the workflow could access the repository's dependency data for that Pull Request.

The owner reported during setup that two related security checkboxes were already selected and manually enabled the remaining one, but the conversation did not record the exact mapping to the individual UI controls. The exact states of these two settings therefore remain unverified:

- Dependabot alerts
- Dependabot security updates

The connected GitHub integration cannot independently read all repository security-and-analysis settings. Do not infer the alert or security-update states from the successful Dependency Review run. In particular:

- Weekly Dependabot version updates in `.github/dependabot.yml` are not the same thing as Dependabot security updates.
- A successful Dependency Review run does not prove that Dependabot alerts or security updates are enabled.
- A configured CodeQL workflow is not proof that every repository security feature is enabled.

Open [Repository Security / Advanced Security settings](https://github.com/hatinati2/WaterWall-Manager/settings/security_analysis) in the GitHub UI and verify the two remaining controls by their exact labels.

## 4. Remaining actions

- [ ] Confirm the exact live state of Dependabot alerts.
- [ ] Confirm the exact live state of Dependabot security updates.

### Final project close-out — intentionally deferred

After product testing and the other planned acceptance work have been assessed:

- [ ] Add the four CI checks and three CodeQL checks to the `main` Ruleset, selecting only exact names actually offered by GitHub.
- [ ] Consider adding `Dependency Review` only after its prerequisite and a fresh successful run are verified.
- [ ] Enable strict up-to-date enforcement at the same time, then re-read the Ruleset to verify the saved settings.

These are final repository-hardening tasks, not prerequisites for the current product-testing phase.

## 5. Operating notes

- The owner can configure repository-administration settings through the GitHub UI.
- The connected integration's inability to read or write an administration endpoint must not be interpreted as proof that the owner's GitHub account lacks permission or that a setting is off.
- Do not claim that all CI, CodeQL, or Dependency Review checks are enforced until the Ruleset's required-check list is populated and verified.
- Repository permission to edit or merge code is not authorization to install, deploy, or operate anything on a real server.
