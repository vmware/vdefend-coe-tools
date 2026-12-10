#!/usr/bin/env python3
"""Render each tool's built docs page to a PDF inside the built site/ directory.

Run after `zensical build`. PDFs are build artifacts: they are written to
site/tools/<slug>/<slug>.pdf (gitignored) and deployed with the site, never
committed. A headless Chromium is used so Mermaid diagrams render.
"""

from __future__ import annotations

import functools
import http.server
import os
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = REPO_ROOT / "site"
TOOLS_DIR = REPO_ROOT / "tools"


def tool_slugs() -> list[str]:
    return sorted(
        p.name
        for p in TOOLS_DIR.iterdir()
        if p.is_dir()
        and not p.name.startswith(("_", "."))
        and (p / "tool.yaml").is_file()
        and (p / "README.md").is_file()
    )


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    """Static file handler that only logs failed (4xx/5xx) requests."""

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    def log_request(self, code="-", size="-") -> None:
        try:
            failed = int(code) >= 400
        except (TypeError, ValueError):
            failed = True
        if failed:
            print(f"HTTP {code}: {self.requestline}", file=sys.stderr)


def serve(directory: Path) -> http.server.ThreadingHTTPServer:
    handler = functools.partial(QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    if not SITE_DIR.is_dir():
        print("site/ not found - run `zensical build` first", file=sys.stderr)
        return 1

    slugs = tool_slugs()
    if not slugs:
        print("No tools to export.")
        return 0

    server = serve(SITE_DIR)
    base = f"http://127.0.0.1:{server.server_port}"
    failed = False

    with sync_playwright() as pw:
        # Set PDF_BROWSER_CHANNEL=chrome (or msedge) to use an installed browser
        # instead of Playwright's downloaded Chromium (handy behind TLS proxies).
        browser = pw.chromium.launch(channel=os.environ.get("PDF_BROWSER_CHANNEL") or None)
        page = browser.new_page()
        for slug in slugs:
            out = SITE_DIR / "tools" / slug / f"{slug}.pdf"
            try:
                page.goto(f"{base}/tools/{slug}/", wait_until="networkidle")
                # Wait for Mermaid diagrams (if any) to render. Material renders
                # them into a closed shadow root, so the light DOM can't be
                # inspected for an <svg>; instead the source text is removed
                # and the element gains a height once the diagram is drawn.
                page.wait_for_function(
                    "() => [...document.querySelectorAll('.mermaid')].every("
                    "el => el.textContent.trim() === '' "
                    "&& el.getBoundingClientRect().height > 0)",
                    timeout=30000,
                )
                page.emulate_media(media="print")
                page.pdf(
                    path=str(out),
                    format="A4",
                    print_background=True,
                    margin={"top": "15mm", "bottom": "15mm", "left": "12mm", "right": "12mm"},
                )
                print(f"Wrote {out.relative_to(REPO_ROOT)}")
            except Exception as exc:  # noqa: BLE001
                failed = True
                print(f"FAILED {slug}: {exc}", file=sys.stderr)
        browser.close()

    server.shutdown()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
