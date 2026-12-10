# Documentation

The documentation is plain Markdown under `docs/`. It does not depend on a site generator, and GitHub renders it as it is.

## Rules for pages

- Write for a reader who has not seen the repository. Use short sections and tables for comparisons.
- Never include a real address, domain, port in use, host name, account name, key, token or webhook URL. Use documentation ranges and `example.com`.
- Do not put Mermaid blocks or ASCII diagrams in a page. A diagram is a Mermaid source in `docs/assets/diagrams/<name>.mmd` and two images, `<name>-light.png` and `<name>-dark.png`, rendered on a transparent background at twice the display size with no metadata. A page embeds both with a `<picture>` element so that the reader sees the variant that fits their color scheme.
- Diagram labels are Title Case and one to four words.
- Generated pages (`docs/reference/variables.md`, `docs/reference/roles.md`) are never edited by hand: change the role definition and run `python3 tools/generate_reference.py`. CI fails when they drift.
- The role definitions (`roles/*/meta/argument_specs.yml`) and the code are the source of truth. Prose must not contradict them.

## Rendering diagrams

Render with a headless browser and a locally installed Mermaid in a git-ignored folder (`.tools/`), then delete the tooling. Strip any metadata and inspect each image, because the privacy scan also checks PNG metadata and a diagram is as much a publication as a page.

## The site generator

`mkdocs.yml` describes the navigation and theme and is read by both generators below. The pages are identical for both.

| | Zensical | MkDocs with Material |
|---|---|---|
| Role | Preferred | Fallback |
| Maturity | Pre-1.0 and moving quickly | Stable; the Material theme is in maintenance mode and MkDocs 2.0 is a rewrite that does not read the same configuration |
| Pinned version | 0.0.67 | MkDocs 1.6.1, Material 9.7.7 |
| Result on this project | Builds all pages, tables and images in under a second | Builds the same pages in strict mode (broken links fail the build) |
| Diagram images | `<picture>` works; it follows the operating-system color scheme, not the site's toggle | Same |

### Reproducible builds

`requirements-docs.txt` (Zensical) and `requirements-docs-fallback.txt` (MkDocs) pin every package, including the indirect ones, to the versions that were validated. Nothing floats. To update, install the new versions in a clean environment, rebuild, compare the result, and replace the pins together.

- **Validated:** Python 3.10.11 on Windows. Both pin files were installed into a fresh virtual environment and both generators built every page (MkDocs in strict mode).
- **Validated on GitHub:** the `docs` workflow installed the pinned requirements on the runner and both generators built every page. The runner's Python version was not printed in that run; the workflow now prints it, so the next run records it. Newer Zensical releases need a newer Python than 3.10, so the pinned version is the newest one validated here.

Build locally in a throwaway virtual environment:

```sh
python3 -m venv .tools/docs-venv
.tools/docs-venv/bin/pip install -r requirements-docs.txt
.tools/docs-venv/bin/zensical build --clean       # writes the git-ignored site/ folder
```

The fallback:

```sh
.tools/docs-venv/bin/pip install -r requirements-docs-fallback.txt
.tools/docs-venv/bin/mkdocs build --strict
```

CI builds the site with both generators on every change. After a push to `main`, the publish job commits the generated Zensical site to the `pages` branch (generated static files only; see [Enforcement](enforcement.md#the-generated-website-the-pages-branch)). The site loads no web fonts and makes no request to a third party when it is read; a link you click leaves the site. The maintainer enables GitHub Pages in the repository settings (source: the `pages` branch, root folder); GitHub Pages for a private repository needs a paid plan, so it is normally enabled once the repository is public.

## Planned: configurator

A configurator that generates a variables file from answers is a possible later addition. It will be built on the generated schema (`schema/secure_vps.schema.json`) once the variables are stable, so it cannot drift from the roles.
