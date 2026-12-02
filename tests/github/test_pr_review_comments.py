"""Tests for mapping scanner findings to pull-request review comment lines."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import pr_review_comments  # noqa: E402


class ReviewCommentMappingTests(unittest.TestCase):
    def test_maps_added_lines_and_groups_findings_on_the_same_line(self):
        report = {
            "findings": [
                {"rule_id": "SS-001", "severity": "high", "title": "First", "location": {"file": "src/lib.rs", "line": 11}},
                {"rule_id": "SS-002", "severity": "medium", "title": "Second", "location": {"file": "src/lib.rs", "line": 11}},
                {"rule_id": "SS-003", "severity": "low", "title": "Unchanged", "location": {"file": "src/lib.rs", "line": 9}},
                {"rule_id": "SS-004", "severity": "low", "title": "Missing", "location": {"file": "src/other.rs", "line": 4}},
            ]
        }
        files = [{"filename": "src/lib.rs", "patch": "@@ -9,2 +9,3 @@\n context\n+added\n+also added"}]

        comments = pr_review_comments.build_comments(report, files, max_comments=50)

        self.assertEqual(len(comments), 1)
        self.assertEqual(comments[0]["path"], "src/lib.rs")
        self.assertEqual(comments[0]["line"], 11)
        self.assertEqual(comments[0]["side"], "RIGHT")
        self.assertIn("SS-001", comments[0]["body"])
        self.assertIn("SS-002", comments[0]["body"])
        self.assertNotIn("SS-003", comments[0]["body"])

    def test_ignores_unchanged_deleted_and_missing_patch_lines(self):
        files = [{"filename": "src/lib.rs", "patch": "@@ -3,2 +3,2 @@\n-old\n+new\n context"}]
        self.assertEqual(pr_review_comments.diff_positions(files), {("src/lib.rs", 3)})


if __name__ == "__main__":
    unittest.main()
