# antigravity-pr-review

Automated pull request code reviews powered by **Google Antigravity**, packaged as both a **Reusable GitHub Workflow** (`.github/workflows/pr-review.yml`) and a **Composite Action** (`action.yml`).

## Features

- **Multi-model resilience:** Configurable primary + fallback Gemini model chain with 404 fast-fail (immediate rotation without backoff) and automatic `v1beta/models` REST discovery (using `x-goog-api-key` header auth).
- **Sticky PR comments & dialogue memory:** Updates a single `<!-- antigravity-pr-review -->` comment per PR, archives prior rounds in a collapsible `<details>` block, ingests author replies, and enforces anti-goalpost-moving rules.
- **3-tier severity rubric & reactions:** Classifies findings into `🔴 Critical / Urgent`, `🟠 Important`, and `🟢 Suggested / Refactoring`, updating the trigger comment reaction from `👀` → `🚀` (clean / suggestions-only), `👍` (open Critical/Important), or `😕` (error/rate-limit).
- **Defense-in-depth security:**
  - Comment triggers restricted by default to `OWNER,MEMBER,COLLABORATOR` (`allowed_trigger_associations`).
  - Fork PRs skipped by default on `issue_comment` (`allow_fork_prs: false`) and gracefully skipped when `GEMINI_API_KEY` is unavailable.
  - Sensitive/key files (`.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*id_rsa*`, `*id_ed25519*`) excluded from `git diff` by default.
  - Runtime secret & credential redaction (`GEMINI_API_KEY`, `GH_TOKEN`, Google API keys, GitHub tokens, Bearer headers, PEM blocks) before logging or posting error notices.
  - Path-traversal protection on `guidelines_files`, SHA-pinned third-party actions, and `uv --frozen` dependency isolation.

---

## Set Up with an AI Coding Agent (`/grill-me` Prompt)

If you use an AI coding agent (Antigravity, Claude Code, Codex, Cursor, etc.) in your repository, copy and paste this prompt to have it inspect your repo, interview you on your preferences, and generate the workflow for you:

```text
Set up automated PR reviews in this repository using the shared GitHub reusable workflow `davidlwarner/antigravity-pr-review/.github/workflows/pr-review.yml@v1`.

First, inspect this repository to understand:
- Our primary languages/frameworks and default branch
- Any existing guideline files (e.g. `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`)
- Generated files, build outputs, or asset paths that should be excluded from diffs

Then use `/grill-me` (ask me one question at a time with a recommended default for each) to align on:
1. Whether review failures (e.g. API rate limits or outages) should be non-blocking (`fail_on_error: false`, recommended) or blocking (`fail_on_error: true`).
2. Trigger events: automatic on PR open/ready + manual `@antigravity review` comments (recommended), or comment-only, and whether to customize `trigger_phrase`.
3. Comment trigger security: keep default `allowed_trigger_associations: 'OWNER,MEMBER,COLLABORATOR'` and `allow_fork_prs: false` (recommended), or customize.
4. Repository-specific `review_focus`, `guidelines_files`, and `diff_exclude_patterns` based on what you found in the repo.
5. Whether to wire optional `vars.REVIEW_MODEL` / `vars.REVIEW_FALLBACK_MODELS` repository variables.

Once we align, create `.github/workflows/antigravity-review.yml` following least-privilege permissions (`contents: read`, `pull-requests: write`, `issues: write`), never using `pull_request_target`, and remind me to add the `GEMINI_API_KEY` repository secret in GitHub Settings → Secrets and variables → Actions.
```

---

## Quickstart

### Option 1: Reusable Workflow (Recommended)

1. Add your Gemini API key as a repository secret named `GEMINI_API_KEY` in **Settings → Secrets and variables → Actions**.
2. Create `.github/workflows/antigravity-review.yml` in your repository:

```yaml
name: Antigravity Automated PR Review

on:
  pull_request:
    branches: [ main ]
    types: [ opened, reopened, ready_for_review ]
  issue_comment:
    types: [ created ]
  workflow_dispatch:

concurrency:
  group: antigravity-review-${{ github.event.pull_request.number || github.event.issue.number || github.ref }}
  cancel-in-progress: true

jobs:
  antigravity-review:
    if: >
      github.event_name == 'workflow_dispatch' ||
      (github.event_name == 'pull_request' && github.event.pull_request.draft == false) ||
      (github.event_name == 'issue_comment' && github.event.issue.pull_request &&
       github.event.comment.user.type != 'Bot' &&
       contains(github.event.comment.body, '@antigravity review'))
    uses: davidlwarner/antigravity-pr-review/.github/workflows/pr-review.yml@v1
    with:
      review_model: ${{ vars.REVIEW_MODEL || 'gemini-flash-latest' }}
      review_fallback_models: ${{ vars.REVIEW_FALLBACK_MODELS || 'gemini-pro-latest,gemini-3-flash-preview,gemini-3.1-pro-preview' }}
    secrets:
      GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

### Option 2: Direct Composite Action

Use `davidlwarner/antigravity-pr-review@v1` directly inside a custom job when you want full control over checkout, runner labels, or downstream steps consuming the action's outputs:

```yaml
jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
      issues: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - id: antigravity
        uses: davidlwarner/antigravity-pr-review@v1
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          review_focus: 'Python typing, async safety, and unit test coverage'
          post_comment: 'true'
          fail_on_error: 'false'

      - run: echo "Outcome=${{ steps.antigravity.outputs.outcome }} Reaction=${{ steps.antigravity.outputs.reaction }}"
```

---

## Inputs, Secrets, Outputs & Permissions

### Required Permissions

| Permission | Level | Why It's Needed |
|---|---|---|
| `contents` | `read` | Check out repository and compute `git diff` against base branch |
| `pull-requests` | `write` | Read PR metadata/comments and upsert the sticky review comment |
| `issues` | `write` | Read issue comments and add/remove trigger comment reactions (`👀` → `🚀`/`👍`/`😕`) |

### Secrets

| Secret | Required | Description |
|---|---|---|
| `GEMINI_API_KEY` | No* | Gemini API key for the Antigravity SDK. Marked optional so fork PRs gracefully skip instead of failing workflow parsing. |

### Inputs

| Input | Default | Available In | Description |
|---|---|---|---|
| `gemini_api_key` | `''` | `action.yml` | Gemini API key (passed via `secrets.GEMINI_API_KEY` in `pr-review.yml`). |
| `github_token` | `${{ github.token }}` | `action.yml` | GitHub token for `gh` API calls. |
| `base_ref` | Event base ref or `'main'` | `action.yml` | Target base branch to diff against. |
| `pr_number` | Event PR/issue number | Both | Pull request number to review (useful for `workflow_dispatch`). |
| `trigger_comment_id` | `${{ github.event.comment.id }}` | `action.yml` | Comment ID for reaction updates. |
| `review_model` | `'gemini-flash-latest'` | Both | Primary Gemini model. |
| `review_fallback_models` | `'gemini-pro-latest,gemini-3-flash-preview,gemini-3.1-pro-preview'` | Both | Comma-separated fallback models. |
| `review_focus` | `''` | Both | Optional stack/domain focus appended to the senior reviewer prompt. |
| `guidelines_files` | `'GEMINI.md,AGENTS.md,CLAUDE.md'` | Both | Comma-separated repo-relative guideline files to load if present. |
| `diff_exclude_patterns` | `''` | Both | Comma-separated git pathspecs appended to built-in exclusions. |
| `trigger_phrase` | `'@antigravity review'` | Both | Phrase in PR comments that triggers a manual re-review. |
| `max_diff_bytes` | `'40000'` | Both | Maximum diff size sent to the model before truncation. |
| `attempt_timeout_seconds` | `'150.0'` | Both | Per-model attempt timeout before rotating to a fallback. |
| `python_version` | `'3.11'` | Both | Python version provisioned by `uv`. |
| `post_comment` | `true` / `'true'` | Both | Upsert the sticky PR review comment automatically. |
| `update_reactions` | `true` / `'true'` | Both | Update trigger comment reactions (`👀` → `🚀`/`👍`/`😕`). |
| `fail_on_error` | `false` / `'false'` | Both | Fail the job if review generation errors out. |
| `allowed_trigger_associations` | `'OWNER,MEMBER,COLLABORATOR'` | `pr-review.yml` | Allowed `author_association` roles for `issue_comment` triggers. |
| `allow_fork_prs` | `false` | `pr-review.yml` | Allow authorized maintainers to trigger comment reviews on fork PRs. |
| `timeout_minutes` | `20` | `pr-review.yml` | Maximum job timeout in minutes. |

### Outputs (`action.yml`)

| Output | Description |
|---|---|
| `review_path` | Path to generated `pr_review.md` (empty if not created). |
| `reaction` | Final verdict reaction: `rocket`, `+1`, or `confused`. |
| `has_critical_or_important` | `'true'` if open Critical or Important findings exist, otherwise `'false'`. |
| `outcome` | `'success'` or `'failure'`. |

---

## Security Model

1. **Fork PRs & `pull_request_target` warning:**
   - GitHub intentionally does not expose repository secrets to `pull_request` workflows triggered from forks. When `GEMINI_API_KEY` is unset, `review_pr.py` exits cleanly and skips the review.
   - **Never switch your caller workflow from `pull_request` to `pull_request_target`** without explicit maintainer approval and strict fork isolation—doing so exposes `GEMINI_API_KEY` and write-scoped tokens to untrusted PRs.
2. **Comment trigger authorization (`issue_comment`):**
   - `issue_comment` runs in the base repository's trusted context. By default, `pr-review.yml` rejects comments unless the author has `OWNER`, `MEMBER`, or `COLLABORATOR` association **and** skips fork PRs unless `allow_fork_prs: true` is explicitly set.
3. **Secret-file exclusion & error redaction:**
   - Built-in `git diff` exclusions always omit `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*id_rsa*`, and `*id_ed25519*` so accidentally committed credentials are not sent to Gemini or quoted in public PR comments. (Always pair with GitHub Secret Scanning or a dedicated secret scanner to block secret commits.)
   - `sanitize_sensitive_text()` scrubs runtime `GEMINI_API_KEY` / `GH_TOKEN` / `GITHUB_TOKEN` values plus Google API key, GitHub PAT, Bearer, URL query secret, and PEM block patterns before logging or posting error notices.
4. **Supply-chain hardening:**
   - Third-party actions (`actions/checkout`, `astral-sh/setup-uv`) are pinned to full 40-character commit SHAs and maintained via Dependabot.
   - Dependencies are executed in an isolated `uv` environment using `--frozen --no-dev` against the committed `uv.lock`.

---

## Stack-Specific Examples

### Python
```yaml
uses: davidlwarner/antigravity-pr-review/.github/workflows/pr-review.yml@v1
with:
  guidelines_files: 'AGENTS.md,CLAUDE.md'
  review_focus: 'Python 3.11+ type annotations, async/await correctness, input validation, and pytest coverage'
  diff_exclude_patterns: '**/uv.lock,**/poetry.lock,**/*.snap'
secrets:
  GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

### Node / TypeScript
```yaml
uses: davidlwarner/antigravity-pr-review/.github/workflows/pr-review.yml@v1
with:
  guidelines_files: 'AGENTS.md,CLAUDE.md,GEMINI.md'
  review_focus: 'Strict TypeScript types (no unsafe any), React hook dependencies, XSS/injection safety, and unit tests'
  diff_exclude_patterns: '**/package-lock.json,**/pnpm-lock.yaml,**/yarn.lock,**/dist/**,**/.next/**'
secrets:
  GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

### Flutter / Dart
```yaml
uses: davidlwarner/antigravity-pr-review/.github/workflows/pr-review.yml@v1
with:
  guidelines_files: 'GEMINI.md'
  review_focus: 'Flutter/Dart, Riverpod (ConsumerWidget + Notifier/AsyncNotifier), Freezed immutability, styling conventions, and unit/widget test coverage'
  diff_exclude_patterns: '**/*.g.dart,**/*.freezed.dart,**/*.mocks.dart,**/pubspec.lock,**/assets/**'
secrets:
  GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

---

## Release Tagging (Maintainers)

After merging changes to `main`, publish a semantic version tag and update the moving `v1` major tag so callers pinned to `@v1` receive updates:

```bash
git checkout main && git pull origin main
git tag -a v1.0.0 -m "Release v1.0.0"
git tag -fa v1 -m "Update v1 major tag to v1.0.0"
git push origin v1.0.0
git push origin v1 --force
```

## License

MIT — see [LICENSE](LICENSE).
