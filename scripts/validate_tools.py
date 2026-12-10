#!/usr/bin/env python3
"""Validate tool.yaml metadata and required files for vdefend-coe-tools."""

from __future__ import annotations

import re
import sys
from pathlib import Path
import yaml

ALLOWED_LANGUAGES = {
    "python",
    "go",
    "powershell",
    "terraform",
    "ansible"
}
ALLOWED_CATEGORIES = {
    "assessment",
    "migration",
    "operations",
    "automation",
    "troubleshooting",
}
ALLOWED_STATUSES = {"experimental", "beta", "stable", "deprecated"}
HANDLE_RE = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REQUIRED_FIELDS = {
    "name",
    "slug",
    "description",
    "languages",
    "category",
    "status",
    "version",
    "maintainers",
}


def parse_codeowners(path: Path) -> dict[str, set[str]]:
    """Map tool slug -> lowercase owners, from `/tools/<slug>/ @owner ...` rules.

    Also accepts `/tools/<slug>`, `/tools/<slug>/*` and `/tools/<slug>/**`.
    Multiple rules for the same slug are merged.
    """
    owners: dict[str, set[str]] = {}
    if not path.is_file():
        return owners
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *handles = line.split()
        m = re.fullmatch(r"/?tools/([^/*\s]+)(?:/(?:\*\*?)?)?", pattern)
        if m:
            owners.setdefault(m.group(1), set()).update(h.lower() for h in handles)
    return owners


def validate_tool_dir(tool_dir: Path, codeowners: dict[str, set[str]] | None = None) -> list[str]:
    errors: list[str] = []
    slug = tool_dir.name

    readme = tool_dir / "README.md"
    meta_file = tool_dir / "tool.yaml"

    if not readme.is_file():
        errors.append(f"[{slug}] Missing required README.md")
    if not meta_file.is_file():
        errors.append(f"[{slug}] Missing required tool.yaml")
        return errors

    try:
        data = yaml.safe_load(meta_file.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        return [f"[{slug}] Invalid YAML in tool.yaml: {exc}"]

    if not isinstance(data, dict):
        return [f"[{slug}] tool.yaml must contain a YAML mapping"]

    missing = REQUIRED_FIELDS - set(data.keys())
    if missing:
        errors.append(f"[{slug}] Missing fields in tool.yaml: {sorted(missing)}")
        return errors

    if data["slug"] != slug:
        errors.append(f"[{slug}] tool.yaml slug '{data['slug']}' must match directory name '{slug}'")
    languages = data["languages"]
    if not isinstance(languages, list) or not languages:
        errors.append(f"[{slug}] 'languages' must be a non-empty list. Allowed: {sorted(ALLOWED_LANGUAGES)}")
    else:
        invalid = [lang for lang in languages if lang not in ALLOWED_LANGUAGES]
        if invalid:
            errors.append(f"[{slug}] Invalid languages {invalid}. Allowed: {sorted(ALLOWED_LANGUAGES)}")
        if len(set(map(str, languages))) != len(languages):
            errors.append(f"[{slug}] 'languages' contains duplicates")
    if data["category"] not in ALLOWED_CATEGORIES:
        errors.append(f"[{slug}] Invalid category '{data['category']}'. Allowed: {sorted(ALLOWED_CATEGORIES)}")
    if data["status"] not in ALLOWED_STATUSES:
        errors.append(f"[{slug}] Invalid status '{data['status']}'. Allowed: {sorted(ALLOWED_STATUSES)}")
    if not isinstance(data["maintainers"], list) or not data["maintainers"]:
        errors.append(f"[{slug}] 'maintainers' must be a non-empty list of GitHub handles")
        return errors

    maintainers = [str(m) for m in data["maintainers"]]
    bad = [m for m in maintainers if not HANDLE_RE.match(m)]
    if bad:
        errors.append(
            f"[{slug}] Invalid maintainer handle(s) {bad}. Use GitHub handles with a leading '@', e.g. '@octocat'"
        )
    if len({m.lower() for m in maintainers}) != len(maintainers):
        errors.append(f"[{slug}] 'maintainers' contains duplicates")

    if codeowners is not None:
        if slug not in codeowners:
            errors.append(f"[{slug}] No entry in .github/CODEOWNERS. Add: /tools/{slug}/ {' '.join(maintainers)}")
        else:
            missing_owners = [m for m in maintainers if m.lower() not in codeowners[slug]]
            if missing_owners:
                errors.append(
                    f"[{slug}] Maintainer(s) {missing_owners} listed in tool.yaml but missing from "
                    f".github/CODEOWNERS entry for /tools/{slug}/"
                )

    return errors


def main(argv: list[str]) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    tools_root = repo_root / "tools"

    all_errors: list[str] = []
    codeowners = parse_codeowners(repo_root / ".github" / "CODEOWNERS")

    if len(argv) > 1:
        targets = [tools_root / arg for arg in argv[1:] if arg != "_template"]
        for target in targets:
            if not target.is_dir():
                all_errors.append(f"[{target.name}] Tool directory not found: {target}")
    else:
        targets = [
            p for p in sorted(tools_root.iterdir())
            if p.is_dir() and not p.name.startswith("_") and not p.name.startswith(".")
        ]

    for target in targets:
        if target.is_dir():
            all_errors.extend(validate_tool_dir(target, codeowners))

    if all_errors:
        print("Validation failed:\n" + "\n".join(f"  - {e}" for e in all_errors), file=sys.stderr)
        return 1

    print(f"Validated {len(targets)} tool(s) successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
