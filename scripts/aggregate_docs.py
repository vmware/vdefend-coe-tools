#!/usr/bin/env python3
"""Aggregate per-tool READMEs and metadata into the MkDocs docs/ tree."""

from __future__ import annotations

import shutil
from collections import defaultdict
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
DOCS_TOOLS_DIR = REPO_ROOT / "docs" / "tools"
DOCS_HOME = DOCS_TOOLS_DIR / "index.md"


def maintainer_links(handles: list[str]) -> str:
    """Render GitHub handles (e.g. '@octocat') as profile links."""
    links = []
    for handle in handles:
        user = str(handle).lstrip("@")
        links.append(f"[@{user}](https://github.com/{user})")
    return ", ".join(links)


def build_metadata_header(meta: dict, slug: str) -> str:
    maintainers = maintainer_links(meta.get("maintainers", []))
    min_ver = meta.get("min_product_version", "N/A")
    languages = ", ".join(f"`{lang}`" for lang in meta["languages"])
    source_url = f"https://github.com/vmware/vdefend-coe-tools/tree/main/tools/{slug}"
    return (
        f"---\n"
        f"title: {meta['name']}\n"
        f"---\n\n"
        f"!!! info \"Tool Metadata\"\n"
        f"    **Languages:** {languages} | "
        f"**Category:** `{meta['category']}` | "
        f"**Status:** `{meta['status']}` | "
        f"**Version:** `{meta['version']}`  \n"
        f"    **Min Product Version:** {min_ver} | "
        f"**Maintainers:** {maintainers} | "
        f'<a href="{source_url}" target="_blank" rel="noopener">View Source on GitHub</a> | '
        # Raw HTML so zensical --strict doesn't validate the link: the PDF is
        # generated after the build by scripts/build_pdfs.py.
        f'<a class="pdf-download" href="{slug}.pdf" download>Download PDF</a>\n\n'
    )


def main() -> None:
    if DOCS_TOOLS_DIR.exists():
        shutil.rmtree(DOCS_TOOLS_DIR)
    DOCS_TOOLS_DIR.mkdir(parents=True, exist_ok=True)

    by_category: dict[str, list[dict]] = defaultdict(list)

    for tool_path in sorted(TOOLS_DIR.iterdir()):
        if not tool_path.is_dir() or tool_path.name.startswith(("_", ".")):
            continue

        meta_file = tool_path / "tool.yaml"
        readme_file = tool_path / "README.md"
        if not meta_file.is_file() or not readme_file.is_file():
            continue

        meta = yaml.safe_load(meta_file.read_text(encoding="utf-8"))
        slug = tool_path.name
        dest_dir = DOCS_TOOLS_DIR / slug
        dest_dir.mkdir(parents=True, exist_ok=True)

        # Copy tool README with injected metadata header
        raw_readme = readme_file.read_text(encoding="utf-8")
        header = build_metadata_header(meta, slug)
        (dest_dir / "index.md").write_text(header + raw_readme, encoding="utf-8")

        # Copy optional sub-docs/assets (images, extra guides)
        extra_docs = tool_path / "docs"
        if extra_docs.is_dir():
            shutil.copytree(extra_docs, dest_dir / "docs", dirs_exist_ok=True)

        by_category[meta["category"]].append(meta)

    # Generate master catalog index page (site root redirects here)
    lines = [
        "---\nhide:\n  - toc\n---\n",
        "# vDefend CoE Tools\n",
        "Tools for VMware vDefend, grouped by category. "
        "Select a tool to read its documentation, or use the search bar to find a specific tool, language, or topic.\n",
    ]

    if not by_category:
        lines.append("\n_No tools have been published yet. Check back soon._\n")
    else:
        for category in sorted(by_category.keys()):
            lines.append(f"\n## {category.capitalize()}\n")
            lines.append("| Tool | Description | Languages | Maintainer(s) |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for item in sorted(by_category[category], key=lambda x: x["name"].lower()):
                link = f"[{item['name']}](./{item['slug']}/index.md)"
                langs = ", ".join(f"`{lang}`" for lang in item["languages"])
                maintainers = maintainer_links(item["maintainers"])
                lines.append(
                    f"| {link} | {item['description']} | {langs} | {maintainers} |"
                )

    DOCS_HOME.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
