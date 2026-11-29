#!/usr/bin/env python3
"""
Unit tests for automated PR review status tracking, severity parsing,
model durability, generalization inputs, and secret-leak protection.
"""

import asyncio
import json
import os
import tempfile
import unittest
import urllib.error
from unittest.mock import AsyncMock, MagicMock, patch

from scripts.review_pr import (
    DEFAULT_DIFF_EXCLUDE_PATTERNS,
    build_diff_exclude_args,
    build_system_instructions,
    discover_available_gemini_models,
    finalize_trigger_comment_reaction,
    get_pr_context,
    has_open_critical_or_important_issues,
    is_model_not_found_error,
    load_project_guidelines,
    run_review,
    sanitize_sensitive_text,
)


class TestReviewPrSeverity(unittest.TestCase):
    def tearDown(self):
        if os.path.exists("review_reaction.txt"):
            os.remove("review_reaction.txt")

    def test_empty_or_clean_verdicts(self):
        self.assertFalse(has_open_critical_or_important_issues(""))
        self.assertFalse(has_open_critical_or_important_issues("   \n\t  "))
        self.assertFalse(has_open_critical_or_important_issues("No code changes detected in diff."))
        self.assertFalse(
            has_open_critical_or_important_issues(
                "✅ **No issues found.** All modified code appears clean, formatted, and compliant with project standards."
            )
        )

    def test_all_none_identified(self):
        review = """
### 🔴 Critical / Urgent
- *None identified*

### 🟠 Important
- *None identified*

### 🟢 Suggested / Refactoring
- *None identified*
"""
        self.assertFalse(has_open_critical_or_important_issues(review))

    def test_suggestions_only_returns_false(self):
        review = """
### 🔴 Critical / Urgent
- *None identified*

### 🟠 Important
- *None identified*

### 🟢 Suggested / Refactoring
- **Style**: Consider simplifying this list comprehension for readability.
- **Docs**: Minor typo in `README.md` on line 12.
"""
        self.assertFalse(has_open_critical_or_important_issues(review))

    def test_none_variations(self):
        variations = [
            ("None", "None"),
            ("*None*", "*None*"),
            ("- None.", "- *None.*"),
            ("N/A", "N/A"),
            ("- *None identified*", "- None identified."),
            ("- No critical issues identified.", "- No important issues identified."),
            ("- All previous issues resolved.", "- Addressed."),
        ]
        for crit, imp in variations:
            review = f"""
### 🔴 Critical / Urgent
{crit}

### 🟠 Important
{imp}

### 🟢 Suggested / Refactoring
- Minor suggestion.
"""
            self.assertFalse(
                has_open_critical_or_important_issues(review),
                f"Failed for crit='{crit}', imp='{imp}'",
            )

    def test_critical_issue_present(self):
        review = """
### 🔴 Critical / Urgent
- **Null Pointer Dereference**: In `src/app.py:45`, accessing `user.profile` without a null check will raise an exception at runtime.

### 🟠 Important
- *None identified*

### 🟢 Suggested / Refactoring
- Optional cleanup.
"""
        self.assertTrue(has_open_critical_or_important_issues(review))

    def test_important_issue_present(self):
        review = """
### 🔴 Critical / Urgent
- *None identified*

### 🟠 Important
- **Architecture Violation**: In `src/handlers/home.py`, executing raw SQL directly inside the request handler bypasses the repository layer.

### 🟢 Suggested / Refactoring
- *None identified*
"""
        self.assertTrue(has_open_critical_or_important_issues(review))

    def test_both_critical_and_important_present(self):
        review = """
### 🔴 Critical / Urgent
- Unclosed file handle leak in streaming worker.

### 🟠 Important
- Missing error propagation on network timeout.

### 🟢 Suggested / Refactoring
- *None identified*
"""
        self.assertTrue(has_open_critical_or_important_issues(review))

    def test_prior_history_with_old_critical_does_not_pollute_current_round(self):
        review = """
#### 📋 Issue Resolution Status
- The previous Critical leak in Round 1 has been verified as resolved.
- The previous Important layering issue has been refactored into a service.

### 🔴 Critical / Urgent
- *None identified*

### 🟠 Important
- *None identified*

### 🟢 Suggested / Refactoring
- Consider adding a unit test for the refactored service.

---
<details>
<summary>📜 Prior Review History (1 earlier round)</summary>

#### Round 1 Findings:

### 🔴 Critical / Urgent
- **Fatal crash**: App crashes when loading malformed input.

### 🟠 Important
- Architecture violation.

---
</details>
"""
        self.assertFalse(has_open_critical_or_important_issues(review))

    @patch("subprocess.run")
    def test_finalize_trigger_reaction_success_rocket(self, mock_run):
        mock_list = MagicMock(returncode=0, stdout=json.dumps([{"id": 999, "content": "eyes"}]))
        mock_delete = MagicMock(returncode=0)
        mock_add = MagicMock(returncode=0)
        mock_run.side_effect = [mock_list, mock_delete, mock_add]

        finalize_trigger_comment_reaction(
            comment_id="12345",
            repo="owner/repo",
            success=True,
            has_critical_or_important=False,
        )

        self.assertTrue(os.path.exists("review_reaction.txt"))
        with open("review_reaction.txt", "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "rocket")

        add_call = mock_run.call_args_list[-1]
        self.assertIn("content=rocket", add_call[0][0])

    @patch("subprocess.run")
    def test_finalize_trigger_reaction_success_with_issues_thumbs_up(self, mock_run):
        mock_list = MagicMock(returncode=0, stdout=json.dumps([{"id": 999, "content": "eyes"}]))
        mock_delete = MagicMock(returncode=0)
        mock_add = MagicMock(returncode=0)
        mock_run.side_effect = [mock_list, mock_delete, mock_add]

        finalize_trigger_comment_reaction(
            comment_id="12345",
            repo="owner/repo",
            success=True,
            has_critical_or_important=True,
        )

        self.assertTrue(os.path.exists("review_reaction.txt"))
        with open("review_reaction.txt", "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "+1")

        add_call = mock_run.call_args_list[-1]
        self.assertIn("content=+1", add_call[0][0])

    @patch("subprocess.run")
    def test_finalize_trigger_reaction_failure_confused(self, mock_run):
        mock_list = MagicMock(returncode=0, stdout=json.dumps([]))
        mock_add = MagicMock(returncode=0)
        mock_run.side_effect = [mock_list, mock_add]

        finalize_trigger_comment_reaction(
            comment_id="12345",
            repo="owner/repo",
            success=False,
        )

        self.assertTrue(os.path.exists("review_reaction.txt"))
        with open("review_reaction.txt", "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "confused")

        add_call = mock_run.call_args_list[-1]
        self.assertIn("content=confused", add_call[0][0])

    def test_numbered_issue_list(self):
        review = """
### 🔴 Critical / Urgent
1. First fatal crash when parsing malformed input.
2. Unbounded memory growth in cache.

### 🟠 Important
- *None identified*

### 🟢 Suggested / Refactoring
- *None identified*
"""
        self.assertTrue(has_open_critical_or_important_issues(review))

    def test_finalize_trigger_reaction_without_comment_id(self):
        finalize_trigger_comment_reaction(
            comment_id=None,
            repo=None,
            success=True,
            has_critical_or_important=False,
        )
        self.assertTrue(os.path.exists("review_reaction.txt"))
        with open("review_reaction.txt", "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "rocket")


class TestModelDurability(unittest.TestCase):
    def test_is_model_not_found_error(self):
        self.assertTrue(
            is_model_not_found_error(
                "Error 404, Message: This model models/gemini-2.5-pro is no longer available to new users."
            )
        )
        self.assertTrue(is_model_not_found_error("Status: NOT_FOUND"))
        self.assertTrue(is_model_not_found_error("models/foo is not supported for generateContent"))
        self.assertTrue(is_model_not_found_error("Model is deprecated"))

        self.assertFalse(is_model_not_found_error("429 ResourceExhausted: quota exceeded"))
        self.assertFalse(is_model_not_found_error("503 Service Unavailable: high demand"))
        self.assertFalse(is_model_not_found_error("Attempt timed out after 150s"))

    @patch("urllib.request.urlopen")
    def test_discover_available_gemini_models_filters_ranks_and_uses_header_auth(self, mock_urlopen):
        page1 = {
            "models": [
                {
                    "name": "models/gemini-embedding-001",
                    "supportedGenerationMethods": ["embedContent"],
                },
                {
                    "name": "models/gemini-2.5-flash-tts",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-2.5-flash-image",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-3.1-pro-preview-customtools",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-2.5-flash-lite",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-3.1-pro-preview",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-3-flash-preview",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-3-flash-preview-09-2026",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-3.8-flash",
                    "supportedGenerationMethods": ["generateContent"],
                },
            ],
            "nextPageToken": "page2",
        }
        page2 = {
            "models": [
                {
                    "name": "models/gemini-4.0-flash",
                    "supportedGenerationMethods": ["generateContent"],
                },
                {
                    "name": "models/gemini-4.0-live-preview",
                    "supportedGenerationMethods": ["generateContent"],
                },
            ]
        }

        def make_resp(data):
            cm = MagicMock()
            resp = MagicMock()
            resp.read.return_value = json.dumps(data).encode("utf-8")
            cm.__enter__.return_value = resp
            cm.__exit__.return_value = False
            return cm

        mock_urlopen.side_effect = [make_resp(page1), make_resp(page2)]

        discovered = discover_available_gemini_models(
            api_key="secret-test-key",
            exclude={"gemini-3.8-flash"},
            limit=3,
        )

        self.assertEqual(
            discovered,
            ["gemini-4.0-flash", "gemini-3.1-pro-preview", "gemini-3-flash-preview"],
        )

        # Ensure API key is sent in header and NOT in URL query string
        self.assertEqual(mock_urlopen.call_count, 2)
        for call in mock_urlopen.call_args_list:
            req = call[0][0]
            self.assertNotIn("secret-test-key", req.full_url)
            headers = {k.lower(): v for k, v in req.header_items()}
            self.assertEqual(headers.get("x-goog-api-key"), "secret-test-key")

    @patch("urllib.request.urlopen")
    def test_discover_available_gemini_models_handles_network_error(self, mock_urlopen):
        mock_urlopen.side_effect = urllib.error.URLError("network down")
        self.assertEqual(discover_available_gemini_models("secret-test-key"), [])
        self.assertEqual(discover_available_gemini_models(""), [])

    def test_run_review_fast_fails_404_and_discovers_working_model(self):
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                attempted_models = []

                class FakeResponse:
                    def __init__(self, tokens):
                        self._tokens = list(tokens)

                    def __aiter__(self):
                        return self

                    async def __anext__(self):
                        if not self._tokens:
                            raise StopAsyncIteration
                        return self._tokens.pop(0)

                class FakeAgent:
                    def __init__(self, config):
                        self._model = config["model"]

                    async def __aenter__(self):
                        return self

                    async def __aexit__(self, exc_type, exc, tb):
                        return False

                    async def chat(self, prompt):
                        attempted_models.append(self._model)
                        if self._model in {"bad-model-1", "bad-model-2"}:
                            raise RuntimeError(
                                f"Error 404, Message: models/{self._model} is no longer available to new users, Status: NOT_FOUND"
                            )
                        return FakeResponse(
                            [
                                "#### 📋 Issue Resolution Status\n- Initial review.\n\n"
                                "### 🔴 Critical / Urgent\n- *None identified*\n\n"
                                "### 🟠 Important\n- *None identified*\n\n"
                                "### 🟢 Suggested / Refactoring\n- *None identified*\n"
                            ]
                        )

                with (
                    patch.dict(
                        os.environ,
                        {
                            "GEMINI_API_KEY": "fake-key-12345678",
                            "REVIEW_MODEL": "bad-model-1",
                            "REVIEW_FALLBACK_MODELS": "bad-model-2",
                            "PR_NUMBER": "42",
                        },
                        clear=False,
                    ),
                    patch("scripts.review_pr.get_git_diff", return_value="diff --git a/app.py b/app.py\n+x = 1\n"),
                    patch("scripts.review_pr.get_pr_context", return_value=("", [], None, 1, None)),
                    patch("scripts.review_pr.discover_available_gemini_models", return_value=["discovered-flash"]) as mock_discover,
                    patch("scripts.review_pr.Agent", FakeAgent),
                    patch("scripts.review_pr.LocalAgentConfig", side_effect=lambda **kwargs: kwargs),
                    patch("scripts.review_pr.CapabilitiesConfig", side_effect=lambda **kwargs: kwargs),
                    patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
                ):
                    asyncio.run(run_review())

                self.assertEqual(attempted_models, ["bad-model-1", "bad-model-2", "discovered-flash"])
                mock_sleep.assert_not_called()
                mock_discover.assert_called_once_with("fake-key-12345678", exclude={"bad-model-1", "bad-model-2"})
                self.assertTrue(os.path.exists("pr_review.md"))
                with open("pr_review.md", "r", encoding="utf-8") as f:
                    content = f.read()
                self.assertIn("Antigravity Automated PR Review (Round 1)", content)
                self.assertNotIn("⚠️", content)
            finally:
                os.chdir(orig_cwd)


class TestGeneralizationAndSecurity(unittest.TestCase):
    def test_load_project_guidelines_multi_file_and_blocks_traversal(self):
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as outer_dir:
            repo_dir = os.path.join(outer_dir, "repo")
            os.makedirs(repo_dir)
            with open(os.path.join(outer_dir, "outside_secret.md"), "w", encoding="utf-8") as f:
                f.write("TOP SECRET OUTSIDE REPO")
            with open(os.path.join(repo_dir, "GEMINI.md"), "w", encoding="utf-8") as f:
                f.write("Use strict typing.")
            with open(os.path.join(repo_dir, "AGENTS.md"), "w", encoding="utf-8") as f:
                f.write("Run unit tests before committing.")

            os.chdir(repo_dir)
            try:
                loaded = load_project_guidelines("GEMINI.md,AGENTS.md,CLAUDE.md,../outside_secret.md,/etc/passwd")
                self.assertIsNotNone(loaded)
                self.assertIn("### Guidelines (GEMINI.md)", loaded)
                self.assertIn("Use strict typing.", loaded)
                self.assertIn("### Guidelines (AGENTS.md)", loaded)
                self.assertIn("Run unit tests before committing.", loaded)
                self.assertNotIn("TOP SECRET OUTSIDE REPO", loaded)
                self.assertNotIn("outside_secret.md", loaded)
                self.assertNotIn("/etc/passwd", loaded)
            finally:
                os.chdir(orig_cwd)

    def test_build_system_instructions_generic_and_custom_focus(self):
        base = build_system_instructions(review_focus="", guidelines=None)
        self.assertIn("senior software engineer", base.lower())
        self.assertNotIn("ADDITIONAL REPOSITORY REVIEW FOCUS", base)

        custom = build_system_instructions(
            review_focus="FastAPI async safety and Pydantic v2 validation",
            guidelines="### Guidelines (AGENTS.md)\n\nAlways validate inputs.",
        )
        self.assertIn("ADDITIONAL REPOSITORY REVIEW FOCUS", custom)
        self.assertIn("FastAPI async safety and Pydantic v2 validation", custom)
        self.assertIn("Repository Guidelines:", custom)
        self.assertIn("Always validate inputs.", custom)

    def test_build_diff_exclude_args_includes_secret_files_and_rejects_flags(self):
        args = build_diff_exclude_args("**/dist/**, -evil-flag, :(exclude)**/*.generated.ts, **/.env")
        for default_pat in DEFAULT_DIFF_EXCLUDE_PATTERNS:
            self.assertIn(f":(exclude){default_pat}", args)
        # Sensitive files must always be excluded by default
        self.assertIn(":(exclude)**/.env", args)
        self.assertIn(":(exclude)**/*.pem", args)
        self.assertIn(":(exclude)**/*.key", args)
        self.assertIn(":(exclude)**/*id_rsa*", args)
        # Custom patterns appended cleanly without duplicates or flag injection
        self.assertIn(":(exclude)**/dist/**", args)
        self.assertIn(":(exclude)**/*.generated.ts", args)
        self.assertNotIn(":(exclude)-evil-flag", args)
        self.assertEqual(args.count(":(exclude)**/.env"), 1)

    @patch("subprocess.run")
    def test_get_pr_context_respects_custom_trigger_phrase(self, mock_run):
        comments = [
            {"id": 101, "user": {"login": "alice"}, "body": "/review-bot please"},
            {"id": 102, "user": {"login": "alice"}, "body": "Intentional trade-off for latency."},
        ]
        mock_run.return_value = MagicMock(returncode=0, stdout=json.dumps(comments))

        dialogue, _, _, round_num, trigger_id = get_pr_context(
            pr_number="12",
            repo="owner/repo",
            trigger_phrase="/review-bot",
        )
        self.assertEqual(round_num, 1)
        self.assertEqual(trigger_id, "101")
        self.assertIn("Intentional trade-off for latency.", dialogue)
        self.assertNotIn("/review-bot please", dialogue)

    def test_sanitize_sensitive_text_redacts_env_and_token_patterns(self):
        fake_env_key = "my-super-secret-env-key-9999"
        fake_google_key = "AIzaSyD-1234567890abcdefghijkLMNOPQR"
        fake_gh_token = "ghp_1234567890abcdefghijklmnopqrstuv"
        fake_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----"
        raw = (
            f"Error with {fake_env_key}, google={fake_google_key}, "
            f"gh={fake_gh_token}, Authorization: Bearer tok_abc123XYZ==, "
            f"url=https://example.com?key=abc123&ok=1, pem={fake_pem}"
        )
        with patch.dict(os.environ, {"GEMINI_API_KEY": fake_env_key}, clear=False):
            cleaned = sanitize_sensitive_text(raw)

        self.assertNotIn(fake_env_key, cleaned)
        self.assertNotIn(fake_google_key, cleaned)
        self.assertNotIn(fake_gh_token, cleaned)
        self.assertNotIn("tok_abc123XYZ==", cleaned)
        self.assertNotIn("key=abc123", cleaned)
        self.assertNotIn("MIIEowIBAAKCAQEAtoken", cleaned)
        self.assertIn("[REDACTED]", cleaned)
        self.assertIn("[REDACTED_PRIVATE_KEY]", cleaned)

    def test_run_review_redacts_api_key_in_error_comment(self):
        orig_cwd = os.getcwd()
        fake_key = "AIzaSySecretKeyNeverLeak1234567890"
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                class FailingAgent:
                    def __init__(self, config):
                        pass

                    async def __aenter__(self):
                        return self

                    async def __aexit__(self, exc_type, exc, tb):
                        return False

                    async def chat(self, prompt):
                        raise RuntimeError(f"Auth failure using key={fake_key}")

                with (
                    patch.dict(
                        os.environ,
                        {
                            "GEMINI_API_KEY": fake_key,
                            "REVIEW_MODEL": "only-model",
                            "REVIEW_FALLBACK_MODELS": "",
                            "PR_NUMBER": "7",
                        },
                        clear=False,
                    ),
                    patch("scripts.review_pr.get_git_diff", return_value="diff --git a/x.py b/x.py\n+a = 1\n"),
                    patch("scripts.review_pr.get_pr_context", return_value=("", [], None, 1, None)),
                    patch("scripts.review_pr.Agent", FailingAgent),
                    patch("scripts.review_pr.LocalAgentConfig", side_effect=lambda **kwargs: kwargs),
                    patch("scripts.review_pr.CapabilitiesConfig", side_effect=lambda **kwargs: kwargs),
                    patch("asyncio.sleep", new_callable=AsyncMock),
                ):
                    with self.assertRaises(SystemExit) as cm:
                        asyncio.run(run_review())
                    self.assertEqual(cm.exception.code, 1)

                with open("pr_review.md", "r", encoding="utf-8") as f:
                    comment = f.read()
                self.assertNotIn(fake_key, comment)
                self.assertIn("[REDACTED]", comment)
            finally:
                os.chdir(orig_cwd)


if __name__ == "__main__":
    unittest.main()
