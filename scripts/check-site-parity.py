#!/usr/bin/env python3
"""Parity and regression checks for multiplayer.tech static site (`public/`)."""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"

CANONICAL_ROUTES = [
    "",
    "start",
    "connect",
    "downloads",
    "teams",
    "privacy",
    "blackbird",
    "blackbird/install",
    "blackbird/first-session",
    "blackbird/providers",
    "blackbird/turn-programs",
    "blackbird/context",
    "blackbird/other-programs",
    "blackbird/teams",
    "blackbird/with-people",
    "blackbird/safety",
]


def main() -> int:
    errors: list[str] = []

    # 1. Validate all JSON files under public/
    for json_path in sorted(PUBLIC.rglob("*.json")):
        try:
            json.loads(json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {json_path.relative_to(ROOT)}: {exc}")

    releases = json.loads((PUBLIC / "releases.json").read_text(encoding="utf-8"))
    bb_ver = releases["clients"]["blackbird"]["version"]
    outpost_ver = releases["clients"]["outpost"]["version"]
    outpost_tools = releases["clients"]["outpost"]["localMcp"]["tools"]
    n_tools = len(outpost_tools)
    if n_tools == 0:
        errors.append("releases.json lists no released outpost tools")
    # Versions the site used to name. scripts/sync-releases appends to this list; nothing may still say them.
    superseded = sorted({v for versions in releases.get("superseded", {}).values() for v in versions})

    def stale_versions(text: str) -> list[str]:
        return [v for v in superseded if re.search(r"(?<![0-9.])" + re.escape(v) + r"(?![0-9]|\.[0-9])", text)]

    # 2. Check 1:1 HTML <-> Markdown twins for every canonical route
    for route in CANONICAL_ROUTES:
        rel_dir = PUBLIC / route if route else PUBLIC
        html_path = rel_dir / "index.html"
        md_path = rel_dir / "index.md"
        if not html_path.is_file():
            errors.append(f"Missing HTML page: {html_path.relative_to(ROOT)}")
        if not md_path.is_file():
            errors.append(f"Missing Markdown twin: {md_path.relative_to(ROOT)}")

    # 3. Check every HTML file in public/
    for html_path in sorted(PUBLIC.rglob("*.html")):
        rel = str(html_path.relative_to(ROOT))
        text = html_path.read_text(encoding="utf-8")

        if "<span>Blackbird</span>" in text:
            errors.append(f"Legacy top-line Blackbird masthead in {rel}")
        if "/art/mp-mark.svg" not in text:
            errors.append(f"Missing mp-mark.svg in masthead of {rel}")
        if "<span>multiplayer.tech</span>" not in text:
            errors.append(f"Missing multiplayer.tech wordmark in {rel}")
        if "data-online-counter" not in text:
            errors.append(f"Missing data-online-counter in {rel}")
        if '/online.js' not in text:
            errors.append(f"Missing /online.js script in {rel}")
        if re.search(r'data-online-counter[^>]*aria-live="polite"', text):
            errors.append(f"Found forbidden aria-live=\"polite\" on online counter in {rel}")
        if "KAIH" in text:
            errors.append(f"Invalid room code KAIH in {rel}")
        for stale in stale_versions(text):
            errors.append(f"Superseded version {stale} in {rel}")
        if "antimeme-ai/multiplayer_outpost" in text or "antimeme-ai/multiplayer_site" in text:
            errors.append(f"Stale renamed repo URL in {rel}")

    # 4. Check Markdown & discovery files for KAIH and stale versions
    for pattern in ("*.md", "*.txt", "*.json", "*.xml"):
        for path in sorted(PUBLIC.rglob(pattern)):
            rel = str(path.relative_to(ROOT))
            text = path.read_text(encoding="utf-8")
            if rel == "public/releases.json":
                # the record of superseded versions lives here; everything else is checked against it
                text = json.dumps({k: v for k, v in json.loads(text).items() if k != "superseded"})
            if "KAIH" in text:
                errors.append(f"Invalid room code KAIH in {rel}")
            for stale in stale_versions(text):
                errors.append(f"Superseded version {stale} in {rel}")
            if "antimeme-ai/multiplayer_outpost" in text:
                errors.append(f"Stale renamed repo URL in {rel}")
            if "antimeme-ai/multiplayer_site" in text:
                errors.append(f"Stale renamed repo URL in {rel}")

    # 5. Version & MLS E2EE parity checks against releases.json
    for rel_path, expected_tokens in [
        ("public/index.html", [f"v{bb_ver}", f"v{outpost_ver}", "room.multiplayer.tech", "not end-to-end encrypted", "/privacy/"]),
        ("public/index.md", [f"v{bb_ver}", f"v{outpost_ver}", "room.multiplayer.tech", "not end-to-end encrypted", "/privacy/"]),
        ("public/connect/index.html", [f"v{outpost_ver}", f"{n_tools} local"] + [f"<code>{t}</code>" for t in outpost_tools]),
        ("public/connect/index.md", [f"`{t}`" for t in outpost_tools]),
        ("public/downloads/index.html", [f"v{bb_ver}", f"v{outpost_ver}"]),
        ("public/blackbird/index.html", [f"v{bb_ver}"]),
        ("public/privacy/index.html", ["RFC 9420", "room.multiplayer.tech", "0x0001", "Tier 3", "Tier 0"]),
        ("public/privacy/index.md", ["RFC 9420", "room.multiplayer.tech", "0x0001", "Tier 3", "Tier 0"]),
        ("public/llms.txt", [f"v{bb_ver}", f"v{outpost_ver}", "/connect/index.md", "room.multiplayer.tech"]),
        ("public/llms-full.txt", [f"v{bb_ver}", f"v{outpost_ver}", "RFC 9420", "room.multiplayer.tech"]),
        ("public/server.json", [f"v{bb_ver}", f"v{outpost_ver}"]),
        ("public/.well-known/agent-card.json", [f"v{bb_ver}", f"v{outpost_ver}"]),
        ("public/.well-known/mcp/server-card.json", [f"v{bb_ver}", f"v{outpost_ver}", "party_post_card"]),
    ]:
        text = (ROOT / rel_path).read_text(encoding="utf-8")
        for tok in expected_tokens:
            if tok not in text:
                errors.append(f"Version/token parity miss: {tok!r} not found in {rel_path}")

    downloads_html = (PUBLIC / "downloads" / "index.html").read_text(encoding="utf-8")
    for client in ("outpost", "blackbird"):
        for platform in releases["clients"][client].get("platforms", []):
            filename = platform.get("filename")
            if filename and not re.search(re.escape(filename) + r'">.*?</td>\s*<td[^>]*>' + re.escape(f"{platform['approxSizeMb']} MB") + "</td>", downloads_html, re.S):
                errors.append(f"/downloads/ does not show {filename} at {platform['approxSizeMb']} MB")

    # 6. Ensure www -> apex redirect exists in Pages middleware
    mw_path = ROOT / "functions" / "_middleware.js"
    mw = mw_path.read_text(encoding="utf-8") if mw_path.is_file() else ""
    if "www.multiplayer.tech" not in mw or "301" not in mw:
        errors.append("Missing www -> apex 301 redirect in functions/_middleware.js")

    # 7. Ensure /flight.js is not loaded on / or /blackbird/
    for rel_path in ("public/index.html", "public/blackbird/index.html"):
        if "/flight.js" in (ROOT / rel_path).read_text(encoding="utf-8"):
            errors.append(f"Unexpected /flight.js reference in {rel_path}")

    # 8. Ensure remote MCP worker stays synced with releases.json & invite-only/MLS E2EE copy
    mcp_path = ROOT / "server" / "src" / "mcp_worker.ts"
    if mcp_path.is_file():
        mcp_text = mcp_path.read_text(encoding="utf-8")
        for stale in stale_versions(mcp_text):
            errors.append(f"Superseded version {stale} in server/src/mcp_worker.ts")
        if "clank.party/CODE" in mcp_text:
            errors.append("Stale clank.party/CODE claim in server/src/mcp_worker.ts")
        if f"outpost_mcp_tool_count: {n_tools}" not in mcp_text:
            errors.append(f"outpost_mcp_tool_count mismatch in server/src/mcp_worker.ts (want {n_tools})")
        if f'blackbird_latest_release: "v{bb_ver}"' not in mcp_text:
            errors.append(f"blackbird_latest_release mismatch in server/src/mcp_worker.ts (want v{bb_ver})")
        if f'mp_outpost_latest_release: "v{outpost_ver}"' not in mcp_text:
            errors.append(f"mp_outpost_latest_release mismatch in server/src/mcp_worker.ts (want v{outpost_ver})")
    mcp_content_path = ROOT / "server" / "src" / "mcp_content.ts"
    if mcp_content_path.is_file():
        mcp_content_text = mcp_content_path.read_text(encoding="utf-8")
        for stale in stale_versions(mcp_content_text):
            errors.append(f"Superseded version {stale} in server/src/mcp_content.ts")

    # 9. Overhaul invariants (docs/superpowers/specs/2026-11-27-site-overhaul-design.md)
    css = (PUBLIC / "styles.css").read_text(encoding="utf-8")
    if "--net: #2438dc" not in css:
        errors.append("styles.css: missing network blue token --net: #2438dc")
    if "prefers-color-scheme: light" not in css:
        errors.append("styles.css: missing light scheme")
    if "text-transform: uppercase" in css:
        errors.append("styles.css: capital-letter labels are retired (text-transform: uppercase)")
    if (PUBLIC / "art" / "diagrams").exists():
        errors.append("public/art/diagrams/ should be deleted")
    for html_path in sorted(PUBLIC.rglob("*.html")):
        rel = str(html_path.relative_to(ROOT))
        text = html_path.read_text(encoding="utf-8")
        if "/art/diagrams/" in text:
            errors.append(f"Retired diagram PNG referenced in {rel}")
        if "/example-party.js" in text:
            errors.append(f"Retired /example-party.js script tag in {rel}")
        head = re.search(r"<header[^>]*\bmasthead\b.*?</header>", text, re.S)
        nav = head.group(0) if head else ""
        for href in ('href="/start/"', 'href="/connect/"', 'href="/teams/"', 'href="/login"'):
            if href not in nav:
                errors.append(f"Masthead nav missing {href} in {rel}")
        if 'href="/blackbird/"' in nav:
            errors.append(f"Blackbird is no longer a masthead nav item ({rel})")
        is_blackbird = "public/blackbird/" in rel
        if is_blackbird != ('<html lang="en" data-theme="dark" class="bb">' in text):
            errors.append(f"data-theme=\"dark\" class=\"bb\" must be on Blackbird pages only ({rel})")
    for pattern in ("*.html", "*.md", "*.txt"):
        for path in sorted(PUBLIC.rglob(pattern)):
            if re.search(r"LAN Party(?!!)", path.read_text(encoding="utf-8")):
                errors.append(f"Write \"LAN Party!\" with its exclamation mark in {path.relative_to(ROOT)}")
    # A released tool is never described as waiting on master, and a page that lists the
    # tools inline lists all of them.
    for pattern in ("*.html", "*.md", "*.txt"):
        for path in sorted(PUBLIC.rglob(pattern)):
            text = path.read_text(encoding="utf-8")
            if re.search(r"are on (<code>|`)master", text):
                errors.append(f"A released tool is described as being on master in {path.relative_to(ROOT)}")
            named = [t for t in outpost_tools if re.search(r"(<code>|`)" + re.escape(t) + r"(</code>|`)", text)]
            if 0 < len(named) < len(outpost_tools) and len(named) >= 8:
                missing = ", ".join(t for t in outpost_tools if t not in named)
                errors.append(f"{path.relative_to(ROOT)} lists {len(named)} of {len(outpost_tools)} MCP tools (missing: {missing})")
    portal = ROOT / "server" / "src" / "portal_worker.ts"
    if portal.is_file():
        used = set()
        for m in re.finditer(r'class="([^"$]*)"', portal.read_text(encoding="utf-8")):
            used.update(m.group(1).split())
        for cls in sorted(used):
            if not re.search(r"\." + re.escape(cls) + r"(?![\w-])", css):
                errors.append(f"styles.css has no rule for /account/ class .{cls}")

    if errors:
        print(f"FAIL ({len(errors)} issue(s)):")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(
        f"OK: {len(CANONICAL_ROUTES)} routes + twins verified, "
        f"versions synced (blackbird v{bb_ver}, mp-outpost v{outpost_ver}), "
        f"zero masthead/code/handle regressions."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
