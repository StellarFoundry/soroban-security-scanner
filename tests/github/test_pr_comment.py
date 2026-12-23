"""Tests for the sticky pull-request comment helper."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[2] / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import pr_comment  # noqa: E402


BOT = "github-actions[bot]"


def bot_comment(comment_id, body):
    return {"id": comment_id, "body": body, "user": {"login": BOT}}


class FakeGh:
    """Minimal in-memory stand-in for the ``gh api`` command."""

    def __init__(self, comments=None):
        self.comments = list(comments or [])
        self.calls = []
        self.next_id = 100

    def __call__(self, arguments, payload=None):
        self.calls.append((list(arguments), payload))
        method = "GET"
        if "--method" in arguments:
            method = arguments[arguments.index("--method") + 1]

        if method == "GET":
            return json.dumps([self.comments])
        if method == "POST":
            comment = {
                "id": self.next_id,
                "body": payload["body"],
                "user": {"login": BOT},
            }
            self.next_id += 1
            self.comments.append(comment)
            return json.dumps(comment)
        if method == "PATCH":
            comment_id = int(arguments[-1].rsplit("/", 1)[-1])
            for comment in self.comments:
                if comment["id"] == comment_id:
                    comment["body"] = payload["body"]
                    return json.dumps(comment)
            raise AssertionError(f"comment {comment_id} not found")
        if method == "DELETE":
            comment_id = int(arguments[-1].rsplit("/", 1)[-1])
            self.comments = [c for c in self.comments if c["id"] != comment_id]
            return ""
        raise AssertionError(f"unexpected method {method}")


class NormalizeBodyTests(unittest.TestCase):
    def test_adds_exactly_one_marker(self):
        body = pr_comment.normalize_body("### Scan\n\n1 finding\n")
        self.assertTrue(body.startswith(pr_comment.MARKER + "\n"))
        self.assertEqual(body.count(pr_comment.MARKER), 1)

    def test_existing_marker_is_not_duplicated(self):
        body = pr_comment.normalize_body(
            f"{pr_comment.MARKER}\n### Scan\n{pr_comment.MARKER}\n"
        )
        self.assertEqual(body.count(pr_comment.MARKER), 1)


class StickyCommentTests(unittest.TestCase):
    def test_creates_when_no_marked_comment_exists(self):
        fake = FakeGh(
            comments=[
                {
                    "id": 1,
                    "body": "unrelated review comment",
                    "user": {"login": BOT},
                },
                {"id": 2, "body": "another comment", "user": {"login": BOT}},
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\n2 findings", runner=fake
        )
        self.assertEqual(summary["action"], "created")
        self.assertEqual(summary["duplicates_deleted"], 0)
        self.assertEqual(len(fake.comments), 3)
        self.assertIn(pr_comment.MARKER, fake.comments[-1]["body"])
        self.assertEqual(
            [call[0][0] for call in fake.calls], ["--paginate", "--method"]
        )

    def test_updates_the_existing_marked_comment(self):
        fake = FakeGh(
            comments=[
                bot_comment(7, f"{pr_comment.MARKER}\nold summary"),
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\nnew summary", runner=fake
        )
        self.assertEqual(summary["action"], "updated")
        self.assertEqual(summary["comment_id"], 7)
        self.assertEqual(len(fake.comments), 1)
        self.assertIn("new summary", fake.comments[0]["body"])

    def test_deletes_duplicate_marked_comments(self):
        fake = FakeGh(
            comments=[
                bot_comment(7, f"{pr_comment.MARKER}\nfirst"),
                bot_comment(8, f"{pr_comment.MARKER}\nsecond"),
                bot_comment(9, "not the scanner"),
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\nlatest", runner=fake
        )
        self.assertEqual(summary["action"], "updated")
        self.assertEqual(summary["duplicates_deleted"], 1)
        self.assertEqual([comment["id"] for comment in fake.comments], [7, 9])
        self.assertIn("latest", fake.comments[0]["body"])

    def test_dry_run_reads_but_does_not_write(self):
        fake = FakeGh(
            comments=[bot_comment(7, f"{pr_comment.MARKER}\nold")]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "new", dry_run=True, runner=fake
        )
        self.assertEqual(summary["action"], "update")
        self.assertEqual(len(fake.calls), 1)
        self.assertNotIn("--method", fake.calls[0][0])
        self.assertIn("old", fake.comments[0]["body"])

    def test_foreign_marked_comment_before_bot_comment_is_ignored(self):
        foreign_body = f"{pr_comment.MARKER}\nforeign content"
        fake = FakeGh(
            comments=[
                {"id": 5, "body": foreign_body, "user": {"login": "outsider"}},
                bot_comment(7, f"{pr_comment.MARKER}\nold bot comment"),
                {"id": 8, "body": foreign_body, "user": {"login": "outsider"}},
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\nlatest", runner=fake
        )
        self.assertEqual(summary["action"], "updated")
        self.assertEqual(summary["comment_id"], 7)
        self.assertEqual(summary["duplicates_deleted"], 0)
        self.assertEqual(
            [comment["id"] for comment in fake.comments], [5, 7, 8]
        )
        self.assertEqual(fake.comments[0]["body"], foreign_body)
        self.assertEqual(fake.comments[2]["body"], foreign_body)
        self.assertIn("latest", fake.comments[1]["body"])

    def test_creates_when_only_foreign_marked_comments_exist(self):
        foreign_body = f"{pr_comment.MARKER}\nforeign content"
        fake = FakeGh(
            comments=[
                {"id": 5, "body": foreign_body, "user": {"login": "outsider"}}
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\nnew", runner=fake
        )
        self.assertEqual(summary["action"], "created")
        self.assertEqual(summary["duplicates_deleted"], 0)
        self.assertEqual(len(fake.comments), 2)
        self.assertEqual(fake.comments[0]["body"], foreign_body)
        self.assertEqual(fake.comments[1]["user"]["login"], BOT)

    def test_marked_comment_without_user_is_ignored(self):
        foreign_body = f"{pr_comment.MARKER}\nno author"
        fake = FakeGh(comments=[{"id": 5, "body": foreign_body}])
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "### Scan\n\nnew", runner=fake
        )
        self.assertEqual(summary["action"], "created")
        self.assertEqual(fake.comments[0]["body"], foreign_body)

    def test_configured_author_is_used(self):
        fake = FakeGh(
            comments=[
                bot_comment(7, f"{pr_comment.MARKER}\nold actions comment"),
                {
                    "id": 8,
                    "body": f"{pr_comment.MARKER}\nold app comment",
                    "user": {"login": "my-app[bot]"},
                },
            ]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo",
            36,
            "### Scan\n\nnew",
            author="my-app[bot]",
            runner=fake,
        )
        self.assertEqual(summary["comment_id"], 8)
        self.assertEqual(summary["duplicates_deleted"], 0)
        self.assertEqual([comment["id"] for comment in fake.comments], [7, 8])

    def test_env_configured_token_user_is_used(self):
        fake = FakeGh(
            comments=[
                bot_comment(7, f"{pr_comment.MARKER}\nold actions comment"),
                {
                    "id": 8,
                    "body": f"{pr_comment.MARKER}\nold token comment",
                    "user": {"login": "TokenUser"},
                },
            ]
        )
        with mock.patch.dict(
            os.environ, {pr_comment.AUTHOR_ENV: "tokenuser"}, clear=False
        ):
            summary = pr_comment.upsert_sticky_comment(
                "owner/repo", 36, "### Scan\n\nnew", runner=fake
            )
        self.assertEqual(summary["comment_id"], 8)
        self.assertEqual([comment["id"] for comment in fake.comments], [7, 8])

    def test_find_marked_comments_filters_by_author(self):
        comments = [
            {"id": 5, "body": pr_comment.MARKER, "user": {"login": "outsider"}},
            {"id": 7, "body": pr_comment.MARKER, "user": {"login": BOT}},
        ]
        marked = pr_comment.find_marked_comments(comments)
        self.assertEqual([comment["id"] for comment in marked], [7])


def report(findings):
    return {"findings": findings}


def finding(rule_id, severity="high", file_name="src/lib.rs", line=10, title="title"):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "location": {"file": file_name, "line": line},
        "title": title,
    }


class SummaryTests(unittest.TestCase):
    def test_summary_includes_counts_top_rules_and_report_link(self):
        body = pr_comment.build_summary(
            report(
                [
                    finding("SS-001", title="first"),
                    finding("SS-001", title="second"),
                    finding("SS-002", severity="low"),
                ]
            ),
            changed_files=3,
            report_url="https://github.com/owner/repo/actions/runs/1/artifacts/9",
        )
        self.assertIn("Changed Rust files scanned: 3", body)
        self.assertIn("Findings: 3", body)
        self.assertIn("- `SS-001`: 2", body)
        self.assertIn("- `SS-002`: 1", body)
        self.assertLess(body.index("`SS-001`: 2"), body.index("`SS-002`: 1"))
        self.assertIn(
            "[Full JSON report](https://github.com/owner/repo/actions/runs/1/artifacts/9)",
            body,
        )

    def test_summary_is_bounded_and_sanitizes_untrusted_urls(self):
        findings = [finding(f"SS-{index:03}", title="line\nbreak") for index in range(8)]
        body = pr_comment.build_summary(
            report(findings),
            max_rules=2,
            max_findings=3,
            report_url="javascript:alert(1)",
        )
        self.assertEqual(body.count("- `SS-"), 2 + 3)
        self.assertNotIn("javascript:", body)
        self.assertIn("… and 5 more finding(s)", body)
        self.assertNotIn("line\nbreak", body)

    def test_rerun_updates_single_comment_with_new_summary(self):
        fake = FakeGh()
        first = pr_comment.build_summary(
            report([finding("SS-001"), finding("SS-001")]), changed_files=1
        )
        created = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, first, runner=fake
        )
        self.assertEqual(created["action"], "created")
        self.assertEqual(len(fake.comments), 1)

        second = pr_comment.build_summary(
            report([finding("SS-002", severity="medium")]),
            changed_files=2,
            report_url="https://github.com/owner/repo/actions/runs/2/artifacts/9",
        )
        updated = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, second, runner=fake
        )
        self.assertEqual(updated["action"], "updated")
        self.assertEqual(updated["comment_id"], created["comment_id"])
        self.assertEqual(len(fake.comments), 1)
        self.assertIn("Findings: 1", fake.comments[0]["body"])
        self.assertIn("`SS-002`: 1", fake.comments[0]["body"])
        self.assertNotIn("`SS-001`", fake.comments[0]["body"])

    def test_edited_marked_comment_is_replaced(self):
        fake = FakeGh(
            comments=[bot_comment(7, f"{pr_comment.MARKER}\nmanually edited")]
        )
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "fresh summary", runner=fake
        )
        self.assertEqual(summary["action"], "updated")
        self.assertEqual(len(fake.comments), 1)
        self.assertIn("fresh summary", fake.comments[0]["body"])
        self.assertNotIn("manually edited", fake.comments[0]["body"])

    def test_removed_or_deleted_comment_creates_a_new_one(self):
        fake = FakeGh()
        pr_comment.upsert_sticky_comment("owner/repo", 36, "first", runner=fake)
        fake.comments = []
        summary = pr_comment.upsert_sticky_comment(
            "owner/repo", 36, "after delete", runner=fake
        )
        self.assertEqual(summary["action"], "created")
        self.assertEqual(len(fake.comments), 1)
        self.assertIn("after delete", fake.comments[0]["body"])

    def test_cli_renders_report_without_body_file(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "results.json"
            report_path.write_text(
                json.dumps(report([finding("SS-003")])), encoding="utf-8"
            )
            args = pr_comment.build_parser().parse_args(
                ["--repo", "owner/repo", "--pr", "1", "--report", str(report_path)]
            )
            self.assertIsNone(args.body_file)
            self.assertEqual(args.report, report_path)


class EventNumberTests(unittest.TestCase):
    def test_reads_pull_request_number_from_event(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.json"
            path.write_text(json.dumps({"pull_request": {"number": 42}}))
            self.assertEqual(pr_comment.default_pr_number(str(path)), 42)

    def test_returns_none_for_a_missing_event(self):
        self.assertIsNone(pr_comment.default_pr_number("does-not-exist.json"))


if __name__ == "__main__":
    unittest.main()
