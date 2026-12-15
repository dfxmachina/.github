# 🏛️ Instrumental Centralized Engineering Infrastructure (.github)

This repository serves as the single source of truth for organization-wide templates, shared CI/CD workflows, and community health settings.

---

## 🛠️ GitHub Actions (Shared CI/CD)

We use **GitHub Actions Reusable Workflows** to maintain standard security, linting, and testing pipelines without duplicating code across repositories.

### Available Workflows

* **`pr-template-check.yml`**: Enforces the PR description template (`.github/pull_request_template.md`).
  * *Path:* `dfxmachina/.github/.github/workflows/pr-template-check.yml@main`
* **`dso-review.yml`**: SPEC-0033 DSO review gate and app-repo template-line stopgap.
  * *Path:* `dfxmachina/.github/.github/workflows/dso-review.yml@v1.1.0`
* **`dso-review-recheck.yml`**: Default-branch `workflow_run` recheck that re-runs `dso-review` when a review is submitted or dismissed.
  * *Path:* `dfxmachina/.github/.github/workflows/dso-review-recheck.yml@v1.1.0`

### DSO Review Setup (`dso-review.yml` + `dso-review-recheck.yml`)

Each opted-in repository needs:

1. Organization team `@dfxmachina/dso-reviewers` and a `dso-review` PR label.
2. A dedicated organization GitHub App installed only on opted-in repositories with permissions:
   * Pull requests: Read and write
   * Contents: Read-only
   * Metadata: Read-only
   * Organization members: Read-only
3. A repository environment named `dso-review` restricted to the default branch, with secrets `DSO_REVIEW_APP_ID` (GitHub App Client ID or numeric App ID) and `DSO_REVIEW_APP_PRIVATE_KEY`.
   * **Important (SPEC-0033 R13):** Store both secrets **only** in the `dso-review` environment, never as repository secrets. In the caller examples below, passing `DSO_REVIEW_APP_ID: ${{ secrets.DSO_REVIEW_APP_ID }}` explicitly avoids `secrets: inherit` (so unrelated repo secrets are never forwarded); GitHub resolves the `dso-review` environment secret inside the called job, overriding the empty caller expression.
4. Three caller files in the repository (always pin `uses:` to the full release commit SHA with `# vX.Y.Z`, and pass only the two `dso-review` secrets explicitly instead of `secrets: inherit`):
   * `.github/workflows/dso-review.yml` on `pull_request_target` (`opened`, `edited`, `reopened`, `synchronize`, `ready_for_review`), job id `dso-review`, passing `DSO_REVIEW_APP_ID` and `DSO_REVIEW_APP_PRIVATE_KEY` explicitly.
   * `.github/workflows/dso-review-trigger.yml` on `pull_request_review` (`submitted`, `dismissed`) with `permissions: {}` and no secrets.
   * `.github/workflows/dso-review-recheck.yml` on `workflow_run` for `"DSO review trigger"` (`completed`), with `if: github.event.workflow_run.event == 'pull_request_review'` on the `recheck` job.
5. Add a tag protection ruleset on `dfxmachina/.github` blocking update and deletion of `v*` tags.
6. When enforcing merges, add `dso-review / dso-review` as a required status check (or enforce via an Organization Ruleset Required Workflow so a PR branch cannot spoof the check name) for the target repositories.

**Known Phase 1 limitations:**

* **Terraform `locals`, module inputs, and variable defaults (SPEC-0033 R22):** Diff matching inspects enclosing `resource` / `data` blocks (`.tf` and `.tf.json`) and env-file JSON keys, not `locals` or module internals. Repositories whose Terraform plans run in CircleCI rather than a GitHub Actions `workflow_run` artifact do not pass `plan_artifact_run_id` / `plan_artifact_name` in Phase 1.
* **Advisory vs. app-repo stopgap:** Per SPEC-0033 R10, `mode: diff` stays advisory (`enforce: false`) until the DSO signs the 2-to-4-week false-positive review. The `mode: template` example below shows `enforce: true` as the optional app-repository stopgap where the author explicitly selected DSO review (subject to DSO approval).
* **PR timeline deployments:** Each `dso-review` job targeting the `dso-review` environment records a deployment entry on the PR timeline (standard GitHub Actions behavior for environment-scoped jobs).

**Terraform repository (Phase 1 advisory diff mode):**

```yaml
jobs:
  dso-review:
    uses: dfxmachina/.github/.github/workflows/dso-review.yml@<release-commit-sha> # v1.1.0
    secrets:
      DSO_REVIEW_APP_ID: ${{ secrets.DSO_REVIEW_APP_ID }}
      DSO_REVIEW_APP_PRIVATE_KEY: ${{ secrets.DSO_REVIEW_APP_PRIVATE_KEY }}
    with:
      mode: diff
      enforce: false
```

**Application repository (template-line stopgap, enforced):**

```yaml
jobs:
  dso-review:
    uses: dfxmachina/.github/.github/workflows/dso-review.yml@<release-commit-sha> # v1.1.0
    secrets:
      DSO_REVIEW_APP_ID: ${{ secrets.DSO_REVIEW_APP_ID }}
      DSO_REVIEW_APP_PRIVATE_KEY: ${{ secrets.DSO_REVIEW_APP_PRIVATE_KEY }}
    with:
      mode: template
      template_format: auto
      enforce: true
```

When the repository adds auth, session, and data path regexes, switch `mode` to `both` and pass newline-separated regexes in `auth_paths`.

### How to use it in your Project Repositories

To plug a project repository into our shared CI, create a `.github/workflows/ci.yml` file in your project and reference this repository. Here's an example:

```yaml
name: CI

on:
  # Include edited so a description-only fix re-runs the check, not just the first push.
  pull_request:
    branches: [ main ]
    types: [opened, edited, reopened, synchronize]

jobs:
  run-global-ci:
    uses: dfxmachina/.github/.github/workflows/pr-template-check.yml@main
```

---

## 📝 Global Pull Request Template

The file located at `/.github/pull_request_template.md` acts as the organization-wide default for all incoming PRs.

* 💡 **Automatic Inheritance:** Any repository in our organization that does not have its own local PR template will automatically inherit this one.
* ⚠️ **Local Overrides:** If a specific project requires custom PR parameters (e.g., specialized deployment steps), you can override this global configuration by creating a local `.github/pull_request_template.md` inside that specific repository.

---

## 🔧 Maintenance & Contributions

Because changes to this repository can affect **all active pipelines and pull requests across the entire organization**, please adhere to the following rules:

1. **Protect the Main Branch:** Direct commits to `main` are disabled. All changes must be made via a pull request.
2. **Testing Workflows:** When editing files in `.github/workflows/`, test your changes on a dedicated sandbox branch or sandbox repository before merging.
3. **Pinning Versions:** When updating project repositories to use new workflow features, you can pin to a specific commit or tag (e.g., `@v1`) instead of `@main` to prevent breaking changes.

---
💡 *Questions or need modifications? Contact the **SRE team**.*
