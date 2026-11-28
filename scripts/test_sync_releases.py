#!/usr/bin/env python3
"""Tests for scripts/sync-releases. Run: python3 scripts/test_sync_releases.py"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_loader = importlib.machinery.SourceFileLoader("sync_releases", str(HERE / "sync-releases"))
_spec = importlib.util.spec_from_loader("sync_releases", _loader)
sync = importlib.util.module_from_spec(_spec)
_loader.exec_module(sync)

TOOLS_14 = ["outpost_status", "party_list", "party_members", "party_send", "board_post", "party_poll", "board_read", "party_wait", "party_friends", "party_invite", "party_join", "party_leave", "friend_add", "party_post_card"]
TOOLS_17 = TOOLS_14 + ["inbox_send", "inbox_read", "inbox_ack"]


def state(outpost="v0.7.0", blackbird="v0.9.1", tools=TOOLS_17):
    return {
        "outpost": {"tag": outpost, "published": "2026-11-27", "tools": tools, "assets": [
            {"target": "darwin-arm64", "filename": f"mp-outpost-{outpost}-darwin-arm64.tar.gz", "sha256": "aa", "size_bytes": 7397511}]},
        "blackbird": {"tag": blackbird, "published": "2026-11-28", "assets": [
            {"target": "darwin-arm64", "filename": f"blackbird-{blackbird}-darwin-arm64.tar.gz", "sha256": "bb", "size_bytes": 19153622}]},
    }


class VersionBump(unittest.TestCase):
    def test_replaces_bare_and_v_prefixed(self):
        self.assertEqual(sync.bump_version("Blackbird v0.9.0 (0.9.0)", "0.9.0", "0.9.1"), "Blackbird v0.9.1 (0.9.1)")

    def test_replaces_inside_urls_and_filenames(self):
        text = "releases/download/v0.9.0/blackbird-v0.9.0-darwin-arm64.tar.gz"
        self.assertEqual(sync.bump_version(text, "0.9.0", "0.9.1"), "releases/download/v0.9.1/blackbird-v0.9.1-darwin-arm64.tar.gz")

    def test_leaves_longer_versions_alone(self):
        for other in ("10.9.0", "0.9.01", "0.9.0.1", "1.0.9.0", "SQLite 3.54.1", "Lua 5.5.1"):
            self.assertEqual(sync.bump_version(other, "0.9.0", "0.9.1"), other)

    def test_sentence_final_version_is_replaced(self):
        self.assertEqual(sync.bump_version("is v0.9.0.", "0.9.0", "0.9.1"), "is v0.9.1.")


class ToolCount(unittest.TestCase):
    def test_every_phrase_the_site_uses(self):
        for phrase in ("14 local stdio MCP tools", "(14 tools)", "14 MCP tools", "14 released tools", "14-tool local", "14 tools across", "14 local tools"):
            self.assertEqual(sync.bump_tool_count(phrase, 14, 17), phrase.replace("14", "17"))

    def test_leaves_other_fourteens_alone(self):
        for other in ("14/14 passing", "postgresql@14", "2026-11-14", "114 tools", "0.14 tools", "14 days", "RFC 9420 section 14"):
            self.assertEqual(sync.bump_tool_count(other, 14, 17), other)


class ToolNames(unittest.TestCase):
    def test_reads_the_const(self):
        rs = 'pub const X: usize = 16;\n/// doc "not_a_tool"\npub const TOOL_NAMES: [&str; 3] = [\n    "party_send",\n    "inbox_ack",\n    "board_read",\n];\nfn f() { "later" }'
        self.assertEqual(sync.parse_tool_names(rs), ["party_send", "inbox_ack", "board_read"])

    def test_rejects_a_count_that_disagrees_with_the_list(self):
        with self.assertRaises(ValueError):
            sync.parse_tool_names('TOOL_NAMES: [&str; 3] = ["a", "b"];')

    def test_unknown_tools_fall_under_other(self):
        groups = dict(sync.group_tools(TOOLS_17 + ["party_teleport"]))
        self.assertEqual(groups["Other"], ["party_teleport"])
        self.assertEqual(groups["Dead-drop inbox"], ["inbox_send", "inbox_read", "inbox_ack"])
        self.assertEqual(sum(len(v) for v in groups.values()), 18)


class Blocks(unittest.TestCase):
    PAGE = "<tbody>\n<!-- releases:outpost-tools -->\n  old\n  <!-- /releases:outpost-tools -->\n</tbody>"

    def test_fill_is_idempotent(self):
        once = sync.fill_block(self.PAGE, "outpost-tools", "  new")
        self.assertIn("-->\n  new\n  <!-- /releases", once)
        self.assertNotIn("old", once)
        self.assertEqual(sync.fill_block(once, "outpost-tools", "  new"), once)

    def test_missing_marker_is_an_error(self):
        with self.assertRaises(ValueError):
            sync.fill_block("<tbody></tbody>", "outpost-tools", "x")

    def test_html_rows_escape_ampersands_and_list_every_tool(self):
        html = sync.render_tools_html(TOOLS_17)
        self.assertIn("<strong>Messages &amp; cards</strong>", html)
        for tool in TOOLS_17:
            self.assertIn(f"<code>{tool}</code>", html)


class DownloadSizes(unittest.TestCase):
    ASSETS = state()["outpost"]["assets"]

    def test_html_cell_after_the_link(self):
        row = '<td><a href="https://x/download/v0.7.0/mp-outpost-v0.7.0-darwin-arm64.tar.gz"><code>darwin-arm64.tar.gz</code></a></td>\n  <td class="num">5.9 MB</td>'
        self.assertIn('<td class="num">7.1 MB</td>', sync.set_download_sizes(row, self.ASSETS))

    def test_markdown_bullet(self):
        line = "- macOS Apple Silicon (`darwin-arm64`, 5.9 MB): https://x/download/v0.7.0/mp-outpost-v0.7.0-darwin-arm64.tar.gz"
        self.assertIn("(`darwin-arm64`, 7.1 MB): https://x/", sync.set_download_sizes(line, self.ASSETS))

    def test_other_rows_are_untouched(self):
        row = '<td><a href="https://x/blackbird-v0.9.0-darwin-arm64.tar.gz">x</a></td><td>32.5 MB</td>'
        self.assertEqual(sync.set_download_sizes(row, self.ASSETS), row)


class WholeRun(unittest.TestCase):
    """plan() against a small site: one release moves, the tool list grows, sizes change."""

    def make_site(self, root: Path):
        (root / "public" / "downloads").mkdir(parents=True)
        (root / "public" / "connect").mkdir()
        (root / "server" / "src").mkdir(parents=True)
        (root / "docs").mkdir()
        doc = {"updatedAt": "2026-11-20", "note": "Both mp-outpost v0.7.0 and Blackbird v0.9.0 are live.", "clients": {
            "outpost": {"version": "0.7.0", "releaseUrl": "https://github.com/antimeme-ai/outpost/releases/tag/v0.7.0", "localMcp": {"tools": TOOLS_14},
                        "platforms": [{"target": "darwin-arm64", "os": "macos", "arch": "arm64", "approxSizeMb": 5.9}]},
            "blackbird": {"version": "0.9.0", "releaseUrl": "https://github.com/antimeme-ai/blackbird/releases/tag/v0.9.0",
                          "platforms": [{"target": "darwin-arm64", "os": "macos", "arch": "arm64", "approxSizeMb": 32.5}]}}}
        (root / "public" / "releases.json").write_text(json.dumps(doc, indent=2) + "\n")
        (root / "public" / "index.html").write_text("<p>mp-outpost v0.7.0, Blackbird v0.9.0, 14 tools, Lua 5.5.1</p>\n")
        (root / "public" / "connect" / "index.html").write_text("<h2>14 local stdio MCP tools</h2>\n<tbody>\n<!-- releases:outpost-tools -->\n  stale\n  <!-- /releases:outpost-tools -->\n</tbody>\n")
        (root / "public" / "connect" / "index.md").write_text("<!-- releases:outpost-tools -->\nstale\n<!-- /releases:outpost-tools -->\n")
        (root / "public" / "downloads" / "index.html").write_text('<td><a href="https://x/v0.9.0/blackbird-v0.9.0-darwin-arm64.tar.gz">a</a></td>\n<td>32.5 MB</td>\n')
        (root / "public" / "art.png").write_bytes(b"\x89PNG v0.9.0")
        (root / "server" / "src" / "mcp_worker.ts").write_text('outpost_mcp_tool_count: 14,\nblackbird_latest_release: "v0.9.0",\n')
        (root / "docs" / "CLAIMS.md").write_text("| Blackbird v0.9.0 on GitHub Releases | x |\n| mp-outpost v0.7.0 | y |\n")

    def test_plan_rewrites_everything_that_names_the_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_site(root)
            changes, notes = sync.plan(root, state())
            new = {str(p.relative_to(root)): t for p, t in changes.items()}
            self.assertEqual(new["public/index.html"], "<p>mp-outpost v0.7.0, Blackbird v0.9.1, 17 tools, Lua 5.5.1</p>\n")
            self.assertIn("<h2>17 local stdio MCP tools</h2>", new["public/connect/index.html"])
            self.assertIn("<code>inbox_send</code>", new["public/connect/index.html"])
            self.assertNotIn("stale", new["public/connect/index.html"])
            self.assertIn("- **Dead-drop inbox:** `inbox_send`, `inbox_read`, `inbox_ack`", new["public/connect/index.md"])
            self.assertEqual(new["public/downloads/index.html"], '<td><a href="https://x/v0.9.1/blackbird-v0.9.1-darwin-arm64.tar.gz">a</a></td>\n<td>18.3 MB</td>\n')
            self.assertEqual(new["server/src/mcp_worker.ts"], 'outpost_mcp_tool_count: 17,\nblackbird_latest_release: "v0.9.1",\n')
            doc = json.loads(new["public/releases.json"])
            self.assertEqual(doc["clients"]["blackbird"]["version"], "0.9.1")
            self.assertEqual(doc["clients"]["blackbird"]["releaseUrl"], "https://github.com/antimeme-ai/blackbird/releases/tag/v0.9.1")
            self.assertEqual(doc["clients"]["blackbird"]["platforms"][0]["approxSizeMb"], 18.3)
            self.assertEqual(doc["clients"]["blackbird"]["platforms"][0]["sha256"], "bb")
            self.assertEqual(doc["clients"]["outpost"]["platforms"][0]["sizeBytes"], 7397511)
            self.assertEqual(doc["clients"]["outpost"]["localMcp"]["tools"], TOOLS_17)
            self.assertEqual(doc["superseded"], {"outpost": [], "blackbird": ["0.9.0"]})
            self.assertEqual(doc["updatedAt"], "2026-11-28")
            self.assertEqual(doc["note"], "Both mp-outpost v0.7.0 and Blackbird v0.9.1 are live.")
            self.assertNotIn("public/art.png", new)
            self.assertNotIn("docs/CLAIMS.md", new)
            self.assertTrue(any("blackbird 0.9.0 -> 0.9.1" in n for n in notes))
            self.assertTrue(any("14 -> 17" in n for n in notes))

    def test_a_second_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_site(root)
            changes, _ = sync.plan(root, state())
            for path, text in changes.items():
                path.write_text(text)
            again, notes = sync.plan(root, state())
            self.assertEqual(again, {})
            self.assertEqual(notes, [])

    def test_ledger_rows_naming_superseded_versions_are_reported_not_edited(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_site(root)
            rows = sync.ledger_rows_to_recheck(root, {"outpost": [], "blackbird": ["0.9.0"]})
            self.assertEqual(len(rows), 1)
            self.assertIn("0.9.0", rows[0])


if __name__ == "__main__":
    unittest.main()
