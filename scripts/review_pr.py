#!/usr/bin/env python3
"""
Automated PR Code Review script using the Antigravity Python SDK.
Analyzes the pull request git diff against repository guidelines (e.g. GEMINI.md,
AGENTS.md, CLAUDE.md), ingests previous PR discussion context to avoid repeat or
dismissed issues, and uses a resilient multi-model fallback chain with sticky
comment updates and secret redaction.
"""

import asyncio
import json
import os
import random
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import List, Optional, Tuple

try:
    from google.antigravity import Agent, CapabilitiesConfig, LocalAgentConfig
except ImportError:
    Agent = None
    LocalAgentConfig = None
    CapabilitiesConfig = None

DEFAULT_REVIEW_MODEL = "gemini-flash-latest"
DEFAULT_REVIEW_FALLBACK_MODELS = (
    "gemini-pro-latest,gemini-3-flash-preview,gemini-3.1-pro-preview"
)
DEFAULT_GUIDELINES_FILES = "GEMINI.md,AGENTS.md,CLAUDE.md"
DEFAULT_TRIGGER_PHRASE = "@antigravity review"
DEFAULT_MAX_DIFF_BYTES = 40000
DEFAULT_ATTEMPT_TIMEOUT_SECONDS = 150.0

# Universal binary/lockfile exclusions plus common secret/private-key file patterns
# so sensitive credentials are never sent to the model or quoted in PR comments.
DEFAULT_DIFF_EXCLUDE_PATTERNS: Tuple[str, ...] = (
    # Images & static binaries
    "**/*.png",
    "**/*.jpg",
    "**/*.jpeg",
    "**/*.gif",
    "**/*.webp",
    "**/*.svg",
    "**/*.ico",
    # Lockfiles
    "**/*.lock",
    # Secret & private key files
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/*id_rsa*",
    "**/*id_ed25519*",
)

_NOT_FOUND_TERMS = (
    "404",
    "not_found",
    "not found",
    "no longer available",
    "is not supported for generatecontent",
    "deprecated",
)

_EXCLUDED_MODEL_SUBSTRINGS = (
    "embedding",
    "imagen",
    "veo",
    "tts",
    "audio",
    "image",
    "live",
    "aqa",
    "robotics",
    "computer-use",
    "deep-research",
    "customtools",
    "nano",
)

_MODEL_VERSION_RE = re.compile(r"gemini-(\d+)(?:\.(\d+))?")
_SNAPSHOT_SUFFIX_RE = re.compile(r"(?:-\d{2}-\d{4}|-\d{3}|-exp\b)")
_NUMERIC_ID_RE = re.compile(r"^\d+$")
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_SENSITIVE_ENV_VARS = ("GEMINI_API_KEY", "GH_TOKEN", "GITHUB_TOKEN")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_GOOGLE_API_KEY_RE = re.compile(r"AIza[0-9A-Za-z\-_]{20,}")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z_]{20,}|github_pat_[0-9A-Za-z_]{20,})\b"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9\-._~+/]+=*")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token)=)[^&\s'\"]+"
)


def sanitize_sensitive_text(text: str) -> str:
    """Redact known environment secrets and common credential/key patterns from text."""
    if not text:
        return ""

    sanitized = text
    for env_var in _SENSITIVE_ENV_VARS:
        secret_val = os.getenv(env_var, "")
        if secret_val and len(secret_val) >= 8:
            sanitized = sanitized.replace(secret_val, "[REDACTED]")

    sanitized = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", sanitized)
    sanitized = _GOOGLE_API_KEY_RE.sub("[REDACTED]", sanitized)
    sanitized = _GITHUB_TOKEN_RE.sub("[REDACTED]", sanitized)
    sanitized = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", sanitized)
    sanitized = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", sanitized)
    return sanitized


def _validate_numeric_id(value: Optional[str]) -> Optional[str]:
    """Return stripped value if it is a positive decimal ID, otherwise None."""
    if not value:
        return None
    cleaned = value.strip()
    return cleaned if _NUMERIC_ID_RE.fullmatch(cleaned) else None


def _validate_repo_name(repo: Optional[str]) -> Optional[str]:
    """Return stripped owner/repo if valid, otherwise None."""
    if not repo:
        return None
    cleaned = repo.strip()
    return cleaned if _REPO_NAME_RE.fullmatch(cleaned) else None


def _safe_int_env(name: str, default: int, minimum: int = 1) -> int:
    """Safely parse a positive integer environment variable."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return max(parsed, minimum)
    except ValueError:
        return default


def _safe_float_env(name: str, default: float, minimum: float = 1.0) -> float:
    """Safely parse a positive float environment variable."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = float(raw)
        return max(parsed, minimum)
    except ValueError:
        return default


def build_diff_exclude_args(extra_patterns_raw: Optional[str] = None) -> List[str]:
    """Build git pathspec :(exclude) arguments from defaults and caller patterns."""
    if extra_patterns_raw is None:
        extra_patterns_raw = os.getenv("DIFF_EXCLUDE_PATTERNS", "")

    patterns: List[str] = list(DEFAULT_DIFF_EXCLUDE_PATTERNS)
    seen = set(patterns)

    for raw_item in extra_patterns_raw.split(","):
        pattern = raw_item.strip()
        if not pattern or pattern.startswith("-"):
            continue
        if pattern.startswith(":(exclude)"):
            pattern = pattern[len(":(exclude)"):].strip()
        if not pattern or pattern in seen:
            continue
        seen.add(pattern)
        patterns.append(pattern)

    return [f":(exclude){pattern}" for pattern in patterns]


def get_git_diff(
    base_branch: str, extra_exclude_patterns: Optional[str] = None
) -> Optional[str]:
    """Fetch git diff against the target base branch."""
    clean_base = base_branch.strip()
    if not clean_base or clean_base.startswith("-"):
        print("Error: Invalid base branch name.", file=sys.stderr)
        return None

    try:
        # Ensure base branch is fetched
        subprocess.run(
            ["git", "fetch", "origin", clean_base],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        cmd = [
            "git",
            "diff",
            f"origin/{clean_base}...HEAD",
            "--",
            *build_diff_exclude_args(extra_exclude_patterns),
        ]
        result = subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout
    except Exception as e:
        print(
            f"Error getting git diff: {sanitize_sensitive_text(str(e))}",
            file=sys.stderr,
        )
        return None


def load_project_guidelines(guidelines_files_raw: Optional[str] = None) -> Optional[str]:
    """
    Load repository guideline files (default: GEMINI.md, AGENTS.md, CLAUDE.md).
    Each existing file is included under a section header with its relative path.
    Paths escaping the current working directory are rejected.
    """
    if guidelines_files_raw is None:
        guidelines_files_raw = os.getenv("GUIDELINES_FILES", DEFAULT_GUIDELINES_FILES)

    raw_list = guidelines_files_raw.strip() or DEFAULT_GUIDELINES_FILES
    workspace_root = os.path.realpath(os.getcwd())
    sections: List[str] = []
    seen: set[str] = set()

    for raw_path in raw_list.split(","):
        rel_path = raw_path.strip()
        if not rel_path or os.path.isabs(rel_path):
            continue

        resolved = os.path.realpath(os.path.join(workspace_root, rel_path))
        try:
            common = os.path.commonpath([workspace_root, resolved])
        except ValueError:
            continue

        if common != workspace_root or resolved in seen:
            continue
        seen.add(resolved)

        if os.path.isfile(resolved):
            try:
                with open(resolved, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read().strip()
                if content:
                    sections.append(f"### Guidelines ({rel_path})\n\n{content}")
            except Exception as e:
                print(
                    f"Warning: Could not read {rel_path}: {sanitize_sensitive_text(str(e))}",
                    file=sys.stderr,
                )

    return "\n\n---\n\n".join(sections) if sections else None


def build_system_instructions(
    review_focus: Optional[str] = None,
    guidelines: Optional[str] = None,
) -> str:
    """Build the language-agnostic system prompt with optional review focus and guidelines."""
    if review_focus is None:
        review_focus = os.getenv("REVIEW_FOCUS", "")
    focus_text = review_focus.strip()

    instructions = (
        "You are a senior software engineer and AI code reviewer performing automated PR reviews.\n"
        "IMPORTANT: Do NOT execute any tool calls, shell commands, or functions (such as run_command). "
        "All diff content, repository guidelines, and previous PR discussions are provided directly in this prompt text.\n\n"
        "Review the provided git diff focusing on:\n"
        "1. Correctness & edge cases (null/error handling, state invariants, concurrency, and logic bugs).\n"
        "2. Architecture & maintainability (clean separation of concerns, adherence to repository conventions, avoiding unnecessary complexity).\n"
        "3. Security & data safety (injection risks, auth/permission boundaries, secret/key handling, and untrusted input validation).\n"
        "4. Performance & resource management (hot paths, leaks, unbounded memory/IO growth).\n"
        "5. Tests & verification (adequate unit/integration test coverage for new logic and edge cases).\n\n"
    )

    if focus_text:
        instructions += (
            f"ADDITIONAL REPOSITORY REVIEW FOCUS:\n"
            f"Pay special attention to: {focus_text}\n\n"
        )

    instructions += (
        "STRICT SEVERITY CLASSIFICATION RUBRIC:\n"
        "You MUST categorize all your review findings into exactly three standardized categories:\n\n"
        "### 🔴 Critical / Urgent\n"
        "Definite runtime crashes, memory leaks, security vulnerabilities, secret/key exposure, broken builds/tests, or data corruption.\n\n"
        "### 🟠 Important\n"
        "Confirmed functional defects in core business logic, unhandled fatal exceptions, or direct violations of repository architecture guidelines.\n"
        "IMPORTANT: Issues in this category MUST directly affect the code modified in this PR.\n\n"
        "### 🟢 Suggested / Refactoring\n"
        "Documentation examples or discrepancies, code style improvements, readability enhancements, minor refactors, or non-critical test coverage additions.\n\n"
        "CRITICAL RULES FOR FOLLOW-UP REVIEWS & PREVENTING GOALPOST MOVING:\n"
        "1. RESPECT AUTHOR RESOLUTIONS: Carefully examine the author's responses and commit notes in the Prior Review History. Do NOT re-raise issues the author has dismissed, clarified as intended behavior, or already addressed.\n"
        "2. HIGH BAR FOR UNCHANGED CODE: For code that was already present and unchanged across previous review rounds, do NOT introduce new 'Important' or 'Critical' issues unless it is a severe, unequivocal defect (crash, security flaw, data corruption). If you do identify a severe bug on previously seen code, you MUST prefix the item with '[Newly identified in Round X: <rationale>]'. Never escalate documentation disparities, minor style preferences, or optional additions on unchanged code to 'Important'—these belong strictly in 'Suggested'.\n"
        "3. RESOLUTION STATUS: Begin your review with a '#### 📋 Issue Resolution Status' section summarizing whether previously raised Critical and Important items have been resolved by the author.\n\n"
        "If a category has no items, explicitly state '- *None identified*'.\n"
        "Keep your output structured, clear, constructive, and actionable."
    )

    if guidelines:
        instructions += f"\n\nRepository Guidelines:\n\n{guidelines}"

    return instructions


def get_pr_context(
    pr_number: Optional[str],
    repo: Optional[str],
    trigger_phrase: Optional[str] = None,
) -> Tuple[str, List[Tuple[int, str]], Optional[int], int, Optional[str]]:
    """
    Fetches PR comments to extract:
    1. dialogue_history: text summary of prior reviews and author replies for the prompt
    2. past_reviews: list of (round_num, content) for collapsible history
    3. sticky_comment_id: int ID of the existing review comment (if present)
    4. round_num: next review round number (1, 2, 3...)
    5. detected_trigger_id: comment ID of trigger command (if found in discussion)
    """
    valid_pr = _validate_numeric_id(pr_number)
    if not valid_pr:
        return "", [], None, 1, None

    if trigger_phrase is None:
        trigger_phrase = os.getenv("TRIGGER_PHRASE", DEFAULT_TRIGGER_PHRASE)
    clean_trigger = trigger_phrase.strip() or DEFAULT_TRIGGER_PHRASE
    clean_trigger_lower = clean_trigger.lower()

    valid_repo = _validate_repo_name(repo)
    try:
        if valid_repo:
            api_endpoint = f"repos/{valid_repo}/issues/{valid_pr}/comments"
        else:
            api_endpoint = f"repos/:owner/:repo/issues/{valid_pr}/comments"

        cmd = ["gh", "api", api_endpoint]
        result = subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        comments = json.loads(result.stdout)
    except Exception as e:
        print(
            f"Notice: Could not retrieve PR comments via gh api: {sanitize_sensitive_text(str(e))}",
            file=sys.stderr,
        )
        return "", [], None, 1, None

    dialogue_entries: List[str] = []
    rounds: dict[int, str] = {}
    sticky_comment_id: Optional[int] = None
    detected_trigger_id: Optional[str] = None
    fallback_round_counter = 0

    for comment in comments:
        user = comment.get("user", {}).get("login", "")
        body = comment.get("body", "")
        cid = comment.get("id")

        if "<!-- antigravity-pr-review -->" in body or "### 🤖 Antigravity Automated PR Review" in body:
            # Check if this was a transient error notice rather than a substantive review
            is_notice = any(
                term in body.lower()
                for term in [
                    "rate limits (429)",
                    "encountered an error:",
                    "no code changes detected",
                    "model unreachable",
                    "none of the configured or discovered gemini models were available",
                    "gemini_api_key` secret is not set",
                ]
            )
            if not is_notice:
                if sticky_comment_id is None and cid is not None:
                    sticky_comment_id = cid

                # Check if this comment contains an existing history details block
                history_match = re.search(
                    r"<details>[\s\S]*?<summary>📜 Prior Review History[\s\S]*?</details>",
                    body,
                    re.IGNORECASE,
                )
                if history_match:
                    history_text = history_match.group(0)
                    for m in re.finditer(
                        r"#### Round (\d+) Findings:\s*\n+([\s\S]*?)(?=(?:#### Round \d+ Findings:|</details>|\Z))",
                        history_text,
                    ):
                        r_num = int(m.group(1))
                        r_content = m.group(2).strip().rstrip("-").strip()
                        rounds[r_num] = r_content

                    active_body = body[: history_match.start()].strip()
                else:
                    active_body = body.strip()

                # Determine round number from header if present
                round_match = re.search(r"Review \(Round (\d+)\)", active_body)
                if round_match:
                    active_round = int(round_match.group(1))
                else:
                    fallback_round_counter += 1
                    active_round = fallback_round_counter

                clean_active = active_body.replace("<!-- antigravity-pr-review -->", "").strip()
                clean_active = re.sub(
                    r"^### 🤖 Antigravity Automated PR Review \(Round \d+\)\s*",
                    "",
                    clean_active,
                ).strip()
                rounds[active_round] = clean_active

                dialogue_entries.append(
                    f"#### Antigravity Review (Round {active_round}):\n{clean_active}"
                )
        elif user and "bot" not in user.lower():
            # Author or reviewer response
            clean_author_body = body.strip()
            # Ignore pure trigger commands (e.g. "@antigravity review")
            if clean_author_body.lower().startswith(clean_trigger_lower):
                if cid is not None:
                    detected_trigger_id = str(cid)
            else:
                dialogue_entries.append(f"#### Author Response ({user}):\n{clean_author_body}")

    sorted_past_rounds = sorted(rounds.items())
    round_num = max(rounds.keys(), default=0) + 1
    # Keep the last 4 dialogue entries (e.g. last 2 review cycles) to avoid bloating prompt context
    recent_dialogue = "\n\n---\n\n".join(dialogue_entries[-4:]) if dialogue_entries else ""

    return recent_dialogue, sorted_past_rounds, sticky_comment_id, round_num, detected_trigger_id


def acknowledge_trigger_comment(comment_id: Optional[str], repo: Optional[str]):
    """Add an eyes (👀) reaction to the comment that triggered the review."""
    valid_cid = _validate_numeric_id(comment_id)
    if not valid_cid:
        return
    valid_repo = _validate_repo_name(repo)
    try:
        endpoint = (
            f"repos/{valid_repo}/issues/comments/{valid_cid}/reactions"
            if valid_repo
            else f"repos/:owner/:repo/issues/comments/{valid_cid}/reactions"
        )

        cmd = ["gh", "api", endpoint, "-f", "content=eyes"]
        result = subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        if result.returncode == 0:
            print(f"Acknowledged trigger comment #{valid_cid} with 👀 reaction.", flush=True)
        else:
            print(
                f"Notice: Could not add reaction to trigger comment: {sanitize_sensitive_text(result.stderr.strip())}",
                file=sys.stderr,
            )
    except Exception as e:
        print(
            f"Notice: Could not add reaction to trigger comment: {sanitize_sensitive_text(str(e))}",
            file=sys.stderr,
        )


def _extract_section(text: str, section_keyword: str) -> Optional[str]:
    """Extract content under a markdown heading containing section_keyword until the next heading."""
    pattern = r"(?:^|\n)#{1,4}[^\n]*?\b" + section_keyword + r"\b[^\n]*\n([\s\S]*?)(?=(?:\n#{1,4}\s+|\Z))"
    match = re.search(pattern, text, re.IGNORECASE)
    return match.group(1).strip() if match else None


def _is_empty_or_none_line(line: str) -> bool:
    """Check if a line represents no findings or an empty bullet point."""
    line = line.strip()
    if not line:
        return True
    # Strip markdown markers (*, _, `), bullet points, and leading numbers
    cleaned = re.sub(r"^[\s*\-_•\d\.\)]+", "", line)
    cleaned = re.sub(r"[*_`]", "", cleaned).strip().lower()
    cleaned = re.sub(r"[\.,;:!]+$", "", cleaned).strip()

    if not cleaned:
        return True

    none_patterns = [
        r"^none\b.*",
        r"^n/a\b.*",
        r"^na\b.*",
        r"^nil\b.*",
        r"^no\s+issues?\b.*",
        r"^no\s+defects?\b.*",
        r"^no\s+critical\b.*",
        r"^no\s+important\b.*",
        r"^nothing\s+identified\b.*",
        r"^nothing\s+to\s+report\b.*",
        r"^(all\s+)?(previous\s+)?(issues?\s+)?(resolved|fixed|addressed)\b.*",
        r"^clean\b.*",
    ]
    for pat in none_patterns:
        if re.match(pat, cleaned):
            return True
    return False


def _section_has_issues(section_content: Optional[str]) -> bool:
    """Return True if section content contains any substantive issue findings."""
    if not section_content or not section_content.strip():
        return False
    for line in section_content.strip().splitlines():
        if not _is_empty_or_none_line(line):
            return True
    return False


def has_open_critical_or_important_issues(review_text: str) -> bool:
    """
    Analyzes markdown review text to determine whether there are open Critical or Important issues.
    Returns:
    - False if all issues are resolved, none identified, or only Suggested/Refactoring issues exist.
    - True if there are any substantive findings in Critical or Important categories.
    """
    if not review_text or not review_text.strip():
        return False

    # Ignore prior collapsible review history if present
    details_idx = review_text.find("<details>")
    if details_idx != -1:
        review_text = review_text[:details_idx]

    lower_text = review_text.lower()
    if "no code changes detected" in lower_text:
        return False
    if "✅" in review_text and ("critical" not in lower_text and "important" not in lower_text):
        return False

    critical_content = _extract_section(review_text, "Critical")
    important_content = _extract_section(review_text, "Important")

    return _section_has_issues(critical_content) or _section_has_issues(important_content)


def finalize_trigger_comment_reaction(
    comment_id: Optional[str],
    repo: Optional[str],
    success: bool,
    has_critical_or_important: bool = False,
):
    """
    Replaces the eyes (👀) reaction on the trigger comment with:
    - 🚀 (rocket) on success when all feedback besides suggestions has been addressed
    - 👍 (+1) on success when open Critical or Important feedback remains
    - 😕 (confused) on failure
    """
    new_reaction = ("+1" if has_critical_or_important else "rocket") if success else "confused"
    try:
        with open("review_reaction.txt", "w", encoding="utf-8") as f:
            f.write(new_reaction)
    except Exception as e:
        print(
            f"Notice: Could not write review_reaction.txt: {sanitize_sensitive_text(str(e))}",
            file=sys.stderr,
        )

    valid_cid = _validate_numeric_id(comment_id)
    if not valid_cid:
        return
    valid_repo = _validate_repo_name(repo)
    try:
        endpoint = (
            f"repos/{valid_repo}/issues/comments/{valid_cid}/reactions"
            if valid_repo
            else f"repos/:owner/:repo/issues/comments/{valid_cid}/reactions"
        )

        # 1. Fetch existing reactions to locate and remove any 'eyes' reaction
        list_cmd = ["gh", "api", endpoint]
        res = subprocess.run(
            list_cmd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        if res.returncode == 0:
            try:
                reactions = json.loads(res.stdout)
                for r in reactions:
                    if r.get("content") == "eyes":
                        rid = _validate_numeric_id(str(r.get("id", "")))
                        if rid:
                            subprocess.run(
                                ["gh", "api", f"{endpoint}/{rid}", "-X", "DELETE"],
                                check=False,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                            )
            except Exception:
                pass

        # 2. Add final reaction: rocket if clean/suggestions-only, +1 if critical/important open, confused on failure
        cmd = ["gh", "api", endpoint, "-f", f"content={new_reaction}"]
        result = subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        if result.returncode == 0:
            emoji = ("👍" if has_critical_or_important else "🚀") if success else "😕"
            print(
                f"Updated trigger comment #{valid_cid} reaction to {emoji} ({new_reaction}).",
                flush=True,
            )
        else:
            print(
                f"Notice: Could not add final reaction to trigger comment: {sanitize_sensitive_text(result.stderr.strip())}",
                file=sys.stderr,
            )
    except Exception as e:
        print(
            f"Notice: Could not finalize trigger comment reaction: {sanitize_sensitive_text(str(e))}",
            file=sys.stderr,
        )


def is_model_not_found_error(err_msg: str) -> bool:
    """Return True if err_msg indicates a permanently missing, retired, or unsupported model."""
    lower = err_msg.lower()
    return any(term in lower for term in _NOT_FOUND_TERMS)


def _score_model_id(model_id: str) -> Tuple[int, int, int, int, str]:
    """Rank Gemini model IDs by version, stability (non-snapshot), and tier preference."""
    lower = model_id.lower()
    match = _MODEL_VERSION_RE.search(lower)
    if match:
        major = int(match.group(1))
        minor = int(match.group(2)) if match.group(2) is not None else 0
    else:
        major, minor = 0, 0

    is_non_snapshot = 0 if _SNAPSHOT_SUFFIX_RE.search(lower) else 1

    # Prefer Flash over Pro for PR reviews to optimize feedback latency and token cost.
    if "flash" in lower and "flash-lite" not in lower:
        tier_score = 3
    elif "pro" in lower:
        tier_score = 2
    elif "flash-lite" in lower:
        tier_score = 1
    else:
        tier_score = 0

    return (major, minor, is_non_snapshot, tier_score, lower)


def discover_available_gemini_models(
    api_key: str,
    exclude: Optional[set[str]] = None,
    limit: int = 3,
    timeout: float = 10.0,
) -> List[str]:
    """
    Query the Gemini REST API for active generateContent models as a resilient fallback
    when all configured model names fail with 404/NOT_FOUND.

    Intentionally targets the `v1beta` endpoint because newer preview models and
    rolling `-latest` aliases are exposed there; endpoint or schema errors fail
    gracefully by returning an empty list.
    """
    if not api_key:
        return []

    excluded_ids = exclude or set()
    candidates: List[str] = []
    seen: set[str] = set()
    page_token: Optional[str] = None
    # v1beta is required to discover preview models and rolling -latest aliases.
    base_url = "https://generativelanguage.googleapis.com/v1beta/models"

    try:
        for _ in range(5):
            params = {"pageSize": "100"}
            if page_token:
                params["pageToken"] = page_token
            url = f"{base_url}?{urllib.parse.urlencode(params)}"
            req = urllib.request.Request(
                url,
                headers={"x-goog-api-key": api_key},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))

            for model_info in payload.get("models", []):
                methods = model_info.get("supportedGenerationMethods") or []
                if "generateContent" not in methods:
                    continue

                raw_name = model_info.get("name", "")
                model_id = raw_name[len("models/"):] if raw_name.startswith("models/") else raw_name
                lower_id = model_id.lower()
                if not lower_id.startswith("gemini-") or model_id in excluded_ids or model_id in seen:
                    continue
                if any(sub in lower_id for sub in _EXCLUDED_MODEL_SUBSTRINGS):
                    continue

                seen.add(model_id)
                candidates.append(model_id)

            page_token = payload.get("nextPageToken")
            if not page_token:
                break
    except Exception as e:
        print(
            f"Warning: Could not auto-discover Gemini models: {type(e).__name__}",
            file=sys.stderr,
            flush=True,
        )
        return []

    candidates.sort(key=_score_model_id, reverse=True)
    return candidates[:limit]


def calculate_backoff(
    attempt: int, err_msg: str, is_rate_limit: bool, is_high_demand: bool
) -> float:
    """Calculate exponential backoff delay with random jitter and API header extraction."""
    # Attempt to extract 'retry in Xs' from error message if provided by Gemini API
    match = re.search(r"retry in (\d+(?:\.\d+)?)s", err_msg, re.IGNORECASE)
    if match:
        try:
            return float(match.group(1)) + 2.0
        except ValueError:
            pass

    # Exponential backoff with jitter
    base = 15.0 if is_rate_limit else 20.0 if is_high_demand else 5.0
    jitter = random.uniform(1.0, 5.0)
    delay = (base * (1.8 ** (attempt - 1))) + jitter
    return min(delay, 90.0)


async def run_review():
    raw_base = os.getenv("GITHUB_BASE_REF", "")
    base_branch = raw_base.strip() if raw_base and raw_base.strip() else "main"
    pr_number = _validate_numeric_id(os.getenv("PR_NUMBER", ""))
    repo_name = _validate_repo_name(os.getenv("GITHUB_REPOSITORY", ""))
    trigger_comment_id = _validate_numeric_id(os.getenv("TRIGGER_COMMENT_ID", ""))
    trigger_phrase = (
        os.getenv("TRIGGER_PHRASE", DEFAULT_TRIGGER_PHRASE).strip()
        or DEFAULT_TRIGGER_PHRASE
    )

    # Acknowledge trigger comment with 👀 reaction if provided in env
    if trigger_comment_id:
        acknowledge_trigger_comment(trigger_comment_id, repo_name)

    diff_text = get_git_diff(base_branch)
    if diff_text is None:
        print("Error: Could not retrieve git diff.", file=sys.stderr)
        with open("pr_review.md", "w", encoding="utf-8") as f:
            f.write(
                "<!-- antigravity-pr-review -->\n"
                "### 🤖 Antigravity Automated PR Review\n\n"
                "⚠️ **Git Execution Error:** Failed to retrieve git diff against base branch."
            )
        if trigger_comment_id:
            finalize_trigger_comment_reaction(trigger_comment_id, repo_name, success=False)
        sys.exit(1)

    if not diff_text.strip():
        print("No changes detected in git diff. Skipping review.")
        with open("pr_review.md", "w", encoding="utf-8") as f:
            f.write(
                "<!-- antigravity-pr-review -->\n"
                "### 🤖 Antigravity Automated PR Review\n\n"
                "No code changes detected in diff."
            )
        finalize_trigger_comment_reaction(
            trigger_comment_id,
            repo_name,
            success=True,
            has_critical_or_important=False,
        )
        return

    # Verify GEMINI_API_KEY presence
    if not os.getenv("GEMINI_API_KEY"):
        print(
            "Warning: GEMINI_API_KEY environment variable is not set. Skipping review.",
            file=sys.stderr,
        )
        with open("pr_review.md", "w", encoding="utf-8") as f:
            f.write(
                "<!-- antigravity-pr-review -->\n"
                "### 🤖 Antigravity Automated PR Review\n\n"
                "⚠️ `GEMINI_API_KEY` secret is not set or unavailable (e.g. fork PRs). Skipping automated review."
            )
        if trigger_comment_id:
            finalize_trigger_comment_reaction(trigger_comment_id, repo_name, success=False)
        return

    if Agent is None or LocalAgentConfig is None or CapabilitiesConfig is None:
        print(
            "Error: google-antigravity SDK is not installed.",
            file=sys.stderr,
        )
        with open("pr_review.md", "w", encoding="utf-8") as f:
            f.write(
                "<!-- antigravity-pr-review -->\n"
                "### 🤖 Antigravity Automated PR Review\n\n"
                "⚠️ **Configuration Error:** `google-antigravity` Python package is not installed."
            )
        if trigger_comment_id:
            finalize_trigger_comment_reaction(trigger_comment_id, repo_name, success=False)
        sys.exit(1)

    # Cap diff size cleanly using a configurable limit with a conservative default (40KB)
    max_diff_bytes = _safe_int_env("MAX_DIFF_BYTES", DEFAULT_MAX_DIFF_BYTES, minimum=1024)
    truncated = False
    if len(diff_text) > max_diff_bytes:
        truncated_idx = diff_text.rfind("\n", 0, max_diff_bytes)
        if truncated_idx != -1:
            diff_text = diff_text[:truncated_idx]
        else:
            diff_text = diff_text[:max_diff_bytes]
        truncated = True

    # Ingest PR context and previous dialogue
    (
        dialogue_history,
        past_reviews,
        sticky_comment_id,
        round_num,
        detected_trigger_id,
    ) = get_pr_context(pr_number, repo_name, trigger_phrase=trigger_phrase)
    active_trigger_id = trigger_comment_id or detected_trigger_id
    if not trigger_comment_id and detected_trigger_id:
        acknowledge_trigger_comment(detected_trigger_id, repo_name)

    if sticky_comment_id:
        with open("comment_id.txt", "w", encoding="utf-8") as f:
            f.write(str(sticky_comment_id))
        print(
            f"Found existing sticky review comment ID: {sticky_comment_id} (Review Round {round_num})"
        )
    else:
        print(f"No existing sticky review comment found. Initializing Review Round {round_num}.")

    guidelines = load_project_guidelines()
    system_instructions = build_system_instructions(guidelines=guidelines)

    prompt_parts = [
        f"Please perform a code review for Pull Request #{pr_number or 'current'} (Review Round {round_num}).\n"
    ]
    if dialogue_history:
        prompt_parts.append(
            "### Prior Review History & Author Dialogue:\n"
            f"{dialogue_history}\n\n"
            "---\n"
        )
    prompt_parts.append(
        "### Current Pull Request Git Diff:\n\n"
        f"```diff\n{diff_text}\n```"
    )
    if truncated:
        prompt_parts.append("\n\n*(Note: Diff was truncated due to length constraints)*")

    prompt = "\n".join(prompt_parts)

    # Configure primary model and fallback model chain
    primary_model = os.getenv("REVIEW_MODEL", DEFAULT_REVIEW_MODEL).strip() or DEFAULT_REVIEW_MODEL
    fallback_raw = os.getenv("REVIEW_FALLBACK_MODELS", DEFAULT_REVIEW_FALLBACK_MODELS)
    fallback_models = [m.strip() for m in fallback_raw.split(",") if m.strip()]
    model_candidates = [primary_model] + [m for m in fallback_models if m != primary_model]

    max_transient_retries = max(4, len(model_candidates))
    viable_models = list(model_candidates)
    tried_permanently_failed: set[str] = set()
    discovered_once = False
    attempt_errors: List[str] = []
    attempted_models: List[str] = []
    transient_attempts = 0
    attempt = 0
    model_cursor = 0
    successful_review = None
    last_is_rate_limit = False
    last_is_high_demand = False
    last_err_msg = ""

    while viable_models and transient_attempts < max_transient_retries:
        model_cursor = model_cursor % len(viable_models)
        current_model = viable_models[model_cursor]
        attempt += 1
        if current_model not in attempted_models:
            attempted_models.append(current_model)
        os.environ["GEMINI_MODEL"] = current_model

        config = LocalAgentConfig(
            model=current_model,
            system_instructions=system_instructions,
            capabilities=CapabilitiesConfig(read_only=True),
        )

        attempt_timeout = _safe_float_env(
            "ATTEMPT_TIMEOUT_SECONDS", DEFAULT_ATTEMPT_TIMEOUT_SECONDS, minimum=5.0
        )
        try:
            print(
                f"Initializing Antigravity Agent with model '{current_model}' "
                f"(Attempt {attempt}, Round {round_num})...",
                flush=True,
            )
            review_output: List[str] = []

            async def _chat():
                async with Agent(config) as agent:
                    response = await agent.chat(prompt)
                    async for token in response:
                        review_output.append(token)

            await asyncio.wait_for(_chat(), timeout=attempt_timeout)

            final_review = "".join(review_output).strip()
            # Strip pre-tool policy hook denial notices if present in headless execution
            final_review = re.sub(
                r"(?:Denied by policy|denied by pre-tool hook).*?\(\"denied by pre-tool hook[^\"]*\"\)\s*",
                "",
                final_review,
                flags=re.IGNORECASE | re.DOTALL,
            ).strip()

            # If an internal SDK retry occurred during streaming (e.g. after a retryable HTTP 503),
            # earlier partial response tokens may still be in review_output. Retain only the final, complete review.
            status_header = "#### 📋 Issue Resolution Status"
            if final_review.count(status_header) > 1:
                final_review = final_review[final_review.rfind(status_header):].strip()
            elif final_review.count("### 🔴 Critical / Urgent") > 1:
                final_review = final_review[final_review.rfind("### 🔴 Critical / Urgent"):].strip()

            if not final_review:
                final_review = (
                    "✅ **No issues found.** All modified code appears clean, "
                    "formatted, and compliant with project standards."
                )

            successful_review = final_review
            print(f"Review successfully generated with model '{current_model}'.", flush=True)
            break

        except (Exception, asyncio.TimeoutError) as e:
            if isinstance(e, asyncio.TimeoutError):
                err_msg = f"Attempt timed out after {attempt_timeout:.0f}s"
                is_rate_limit = False
                is_high_demand = True
            else:
                err_msg = sanitize_sensitive_text(str(e))
                is_rate_limit = any(
                    term in err_msg.lower()
                    for term in ["429", "quota", "exhausted", "resourceexhausted"]
                )
                is_high_demand = any(
                    term in err_msg.lower()
                    for term in ["503", "unavailable", "high demand", "overloaded", "timed out"]
                )

            last_is_rate_limit = is_rate_limit
            last_is_high_demand = is_high_demand
            last_err_msg = err_msg
            attempt_errors.append(f"{current_model}: {err_msg}")
            print(
                f"Error on attempt {attempt} using model '{current_model}': {err_msg}",
                file=sys.stderr,
                flush=True,
            )

            if is_model_not_found_error(err_msg):
                tried_permanently_failed.add(current_model)
                viable_models.pop(model_cursor)
                if not viable_models and not discovered_once:
                    discovered_once = True
                    discovered = discover_available_gemini_models(
                        os.getenv("GEMINI_API_KEY", ""),
                        exclude=tried_permanently_failed,
                    )
                    if discovered:
                        print(
                            f"Discovered fallback Gemini models: {', '.join(discovered)}",
                            file=sys.stderr,
                            flush=True,
                        )
                        viable_models.extend(
                            m
                            for m in discovered
                            if m not in tried_permanently_failed and m not in viable_models
                        )
                        model_cursor = 0

                if viable_models:
                    next_model = viable_models[model_cursor % len(viable_models)]
                    print(
                        f"Model '{current_model}' is unavailable (404/NOT_FOUND). "
                        f"Rotating immediately to '{next_model}'...",
                        file=sys.stderr,
                        flush=True,
                    )
                    continue
                break

            transient_attempts += 1
            model_cursor += 1
            if transient_attempts < max_transient_retries:
                wait_time = calculate_backoff(
                    transient_attempts, err_msg, is_rate_limit, is_high_demand
                )
                next_model = viable_models[model_cursor % len(viable_models)]
                print(
                    f"Waiting {wait_time:.1f}s before rotating to model '{next_model}'...",
                    file=sys.stderr,
                    flush=True,
                )
                await asyncio.sleep(wait_time)
                continue
            break

    if successful_review is None:
        header = (
            f"<!-- antigravity-pr-review -->\n"
            f"### 🤖 Antigravity Automated PR Review (Round {round_num})\n\n"
        )
        all_not_found = bool(attempted_models) and len(tried_permanently_failed) == len(
            attempted_models
        )
        attempted_str = ", ".join(attempted_models) if attempted_models else ", ".join(model_candidates)
        safe_last_err = sanitize_sensitive_text(last_err_msg)
        if all_not_found:
            body = (
                f"⚠️ **Automated review failed: none of the configured or discovered Gemini models were available (404/NOT_FOUND).**\n\n"
                f"Attempted models: `{attempted_str}`.\n"
                f"Last error: `{safe_last_err}`\n\n"
                f"Update `REVIEW_MODEL` / `REVIEW_FALLBACK_MODELS` repository variables or workflow defaults, then comment `{trigger_phrase}`."
            )
        elif last_is_rate_limit:
            body = (
                f"⚠️ **Automated review paused due to API rate limits (429).**\n\n"
                f"Attempted models: `{attempted_str}`.\n"
                f"To retry when quota refreshes, comment `{trigger_phrase}` on this PR."
            )
        elif last_is_high_demand:
            body = (
                f"⚠️ **Automated review paused due to model demand spikes or timeouts.**\n\n"
                f"Attempted models: `{attempted_str}`.\n"
                f"To retry, comment `{trigger_phrase}` on this PR."
            )
        else:
            raw_summary = "; ".join(attempt_errors[-3:]) if attempt_errors else last_err_msg
            error_summary = sanitize_sensitive_text(raw_summary)
            body = (
                f"⚠️ **Automated review encountered an error:** `{error_summary}`\n\n"
                f"Attempted models: `{attempted_str}`.\n"
                f"To retry, comment `{trigger_phrase}`."
            )

        with open("pr_review.md", "w", encoding="utf-8") as f:
            f.write(header + body)

        if active_trigger_id:
            finalize_trigger_comment_reaction(active_trigger_id, repo_name, success=False)

        sys.exit(1)

    # Assemble final markdown review
    output_parts = [
        "<!-- antigravity-pr-review -->",
        f"### 🤖 Antigravity Automated PR Review (Round {round_num})\n",
        successful_review,
    ]

    # Append collapsible history if there are previous reviews
    if past_reviews:
        output_parts.append("\n\n---\n")
        output_parts.append("<details>")
        output_parts.append(
            f"<summary>📜 Prior Review History ({len(past_reviews)} earlier "
            f"{'round' if len(past_reviews) == 1 else 'rounds'})</summary>\n"
        )
        for r_num, prev in past_reviews:
            output_parts.append(f"#### Round {r_num} Findings:\n\n{prev}\n\n---\n")
        output_parts.append("</details>")

    assembled_output = "\n".join(output_parts)
    with open("pr_review.md", "w", encoding="utf-8") as f:
        f.write(assembled_output)

    print("Review successfully written to pr_review.md", flush=True)

    has_critical_or_important = has_open_critical_or_important_issues(successful_review)
    finalize_trigger_comment_reaction(
        active_trigger_id,
        repo_name,
        success=True,
        has_critical_or_important=has_critical_or_important,
    )


if __name__ == "__main__":
    try:
        asyncio.run(run_review())
    except Exception as exc:
        t_id = _validate_numeric_id(os.getenv("TRIGGER_COMMENT_ID", ""))
        r_name = _validate_repo_name(os.getenv("GITHUB_REPOSITORY", ""))
        if t_id:
            finalize_trigger_comment_reaction(t_id, r_name, success=False)
        print(
            f"Fatal error during PR review: {sanitize_sensitive_text(str(exc))}",
            file=sys.stderr,
        )
        sys.exit(1)
