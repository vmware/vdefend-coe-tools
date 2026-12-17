# Getting Started (example page)

This page lives in `tools/_template_/docs/getting-started.md`. It is an example of an extra guide that is copied into the site next to the tool's README.

## What happens to this file

1. `scripts/aggregate_docs.py` copies `tools/my-tool-test/docs/` to `docs/tools/my-tool-test/docs/`.
2. MkDocs builds it as a normal page and adds it to the sidebar under the tool.
3. The tool's `README.md` becomes the tool's landing page.

## Linking and images

Links between pages in the same tool use relative paths:

- Back to the other guide: [Troubleshooting](troubleshooting.md)

Images stored in `docs/images/` are copied too:

![Example workflow diagram](images/example-workflow.svg)

## Code blocks

```powershell
# Example only
./Migrator.ps1 -Mode Discovery
```
