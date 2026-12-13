# Repository security settings

This document distinguishes security workflows stored in the repository from GitHub settings configured through repository administration.

**Status last checked:** 14 December 2026  
**Repository:** [hatinati2/WaterWall-Manager](https://github.com/hatinati2/WaterWall-Manager)

## 1. Controls configured in the repository

- **CI:** backend, frontend, shell, and uninstall-integration jobs run through GitHub Actions.
- **Code scanning:** the CodeQL workflow analyzes Python, JavaScript/TypeScript, and GitHub Actions.
- **Dependabot version updates:** `.github/dependabot.yml` schedules weekly updates for backend pip dependencies, frontend npm dependencies, and GitHub Actions.
- **Dependency Review:** `.github/workflows/dependency-review.yml` is configured for Pull Requests to `main` and is intended to fail on newly introduced moderate-or-higher dependency vulnerabilities. Its initial live run failed because GitHub reported that Dependency Review was not supported while the Dependency Graph prerequisite was unavailable. The workflow must be rerun successfully before this control is treated as operational or required.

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

### Required status checks — not yet complete

The Ruleset contains a required-status-check rule, but its required-check list is currently empty:

- **Required status checks:** none
- **Require branches to be up to date:** disabled

Therefore, PR-based changes and basic branch lifecycle protection are active, but successful CI and CodeQL jobs are **not yet mandatory merge conditions**.

The following job names were present and successful in the last inspected CI and CodeQL runs for the current main commit:

**CI**
- `backend`
- `frontend`
- `shell`
- `uninstall-integration`

**CodeQL**
- `Analyze (actions)`
- `Analyze (javascript-typescript)`
- `Analyze (python)`

Select exact names from GitHub's actual required-check picker when this task is resumed. Do not add a name that GitHub does not offer. Add `Dependency Review` only after that workflow has a successful run and its prerequisite is verified.

References:
- [Last verified CI run](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49170575232)
- [Last verified CodeQL run](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49170575235)
- [Edit repository Rulesets](https://github.com/hatinati2/WaterWall-Manager/settings/rules)

## 3. Dependency Graph and Dependabot settings — exact states unverified

The repository owner reported during the 14 December 2026 setup that two related security checkboxes were already selected and manually enabled the remaining one. The conversation did not record the exact mapping from those checkboxes to:

- Dependency Graph
- Dependabot alerts
- Dependabot security updates

The connected GitHub integration cannot independently read all of these repository security-and-analysis settings. Do not infer their individual live states. In particular:

- Weekly Dependabot version updates in `.github/dependabot.yml` are not the same thing as Dependabot security updates.
- The existence of a Dependency Review workflow is not proof that Dependency Graph is available.
- A configured CodeQL workflow is not proof that every repository security feature is enabled.

Open [Repository Security / Advanced Security settings](https://github.com/hatinati2/WaterWall-Manager/settings/security_analysis) in the GitHub UI and verify each control by its exact label. Then rerun the Dependency Review workflow and inspect its result.

## 4. Remaining actions

- [ ] Confirm the exact live state of Dependency Graph.
- [ ] Confirm the exact live state of Dependabot alerts.
- [ ] Confirm the exact live state of Dependabot security updates.
- [ ] Rerun Dependency Review and verify that it succeeds.
- [ ] Add the four CI checks and three CodeQL checks to the `main` Ruleset, selecting only exact names actually offered by GitHub.
- [ ] Add Dependency Review as a required check only after it succeeds.
- [ ] Decide whether to enable the up-to-date requirement at the same time as required checks; it is currently off.

## 5. Operating notes

- The owner can configure repository-administration settings through the GitHub UI.
- The connected integration's inability to read or write an administration endpoint must not be interpreted as proof that the owner's GitHub account lacks permission or that a setting is off.
- Do not claim that all CI, CodeQL, or Dependency Review checks are enforced until the Ruleset's required-check list is populated and verified.
- Repository permission to edit or merge code is not authorization to install, deploy, or operate anything on a real server.
