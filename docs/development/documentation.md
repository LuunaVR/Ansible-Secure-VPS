# Documentation

The documentation is plain Markdown under `docs/`. It does not depend on a site generator, and GitHub renders it as it is.

## Rules for pages

- Write for a reader who has not seen the repository. Use short sections and tables for comparisons.
- Never include a real address, domain, port in use, host name, account name, key, token or webhook URL. Use documentation ranges and `example.com`.
- Do not put Mermaid blocks or ASCII diagrams in a page. A diagram is a Mermaid source in `docs/assets/diagrams/<name>.mmd` and two images, `<name>-light.png` and `<name>-dark.png`, rendered on a transparent background at twice the display size with no metadata. A page embeds both in a `<div class="diagram" markdown>` (copy an existing page): the light and the dark image as Markdown, each in a link to the full-size file, the dark one with an empty description. Markdown, not raw `<img>` tags, because MkDocs does not adjust paths inside raw HTML and the images would be missing from its build. `docs/assets/stylesheets/extra.css` shows the variant that matches the site's own theme toggle, and keeps the labels readable on a phone by letting the diagram scroll sideways instead of shrinking it.
- Diagram labels are Title Case and one to four words.
- Generated pages (`docs/reference/variables.md`, `docs/reference/roles.md`) are never edited by hand: change the role definition and run `python3 tools/generate_reference.py`. CI fails when they drift.
- The role definitions (`roles/*/meta/argument_specs.yml`) and the code are the source of truth. Prose must not contradict them.

## Rendering diagrams

Render with a headless browser and a locally installed Mermaid in a git-ignored folder (`.tools/`), then delete the tooling. Strip any metadata and inspect each image, because the privacy scan also checks PNG metadata and a diagram is as much a publication as a page.

The house style is Mermaid's `base` theme with the ELK layout (set in each source's front matter): white (light) or near-black (dark) rounded nodes with a violet border, the one key component filled violet, containers in a soft neutral, container titles on a solid pill that sits on the container's border where no line crosses it, and edge labels on a solid rounded background. Lines are straight with sharp right-angle turns, used sparingly: no curves, and no line hops. Keep each diagram small enough that its lines do not need to cross. Re-render all diagrams together when the style changes, so the set stays consistent.

## The site generator

`mkdocs.yml` describes the navigation and theme and is read by both generators below. The pages are identical for both.

| | Zensical | MkDocs with Material |
|---|---|---|
| Role | Preferred | Fallback |
| Maturity | Pre-1.0 and moving quickly | Stable; the Material theme is in maintenance mode and MkDocs 2.0 is a rewrite that does not read the same configuration |
| Pinned version | 0.0.67 | MkDocs 1.6.1, Material 9.7.7 |
| Result on this project | Builds all pages, tables and images in under a second | Builds the same pages in strict mode (broken links fail the build) |
| Diagram images | Light and dark variants, chosen by the site's own theme toggle (`extra.css`) | Same |

### Reproducible builds

`requirements-docs.txt` (Zensical) pins every package, including the indirect ones, to the versions that were validated, **with the sha256 of every published file of each version**: pip refuses anything else (hash-checking mode switches on by itself when a requirement has a hash). `requirements-docs-fallback.txt` (MkDocs) pins the versions without hashes: it is only used to prove that the pages stay generator-agnostic, in a job with no write access. Nothing floats. To update a Zensical pin, change the version, take the new digests from the package's PyPI page (or `pip hash`), install into a clean environment, rebuild, compare the result, and replace the pins together.

- **Validated:** Python 3.10.11 on Windows. The hashed pin file installs into a fresh virtual environment (so the dependency closure is complete there) and builds every page; the fallback builds in strict mode.
- **Validated on GitHub:** the `docs` workflow installed the pinned requirements on the runner and both generators built every page. The runner's Python version was not printed in that run; the workflow now prints it, so the next run records it. The hashed file itself has not yet run on the runner. Newer Zensical releases need a newer Python than 3.10, so the pinned version is the newest one validated here.

### The rendered site is checked, not only built

Both generators exit successfully on a site whose code blocks are broken (a missing Markdown extension turns every fence into one wrapped line of inline code). `tools/check_site.py` therefore reads the **built** HTML: every fenced block in a Markdown page must become a `<pre>` block, no inline code may hold a line break, every diagram needs both variants with a description on the visible one, the stylesheet must switch variants with the site's theme, and no third-party resource may be loaded. CI runs it on both builds; `tests/docs` tests the checker against synthetic pages, so it is known to catch the failure it exists for.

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

CI builds the site with both generators on every change and checks the rendered output. After a push to `main`, publishing happens in two separated stages: the `archive` job (read-only token, no credentials on disk) installs the hash-pinned generator, builds and checks the site and uploads it as one archive with its digest; the `publish` job, the only one with write permission, installs no package and runs no generator. It verifies the digest, unpacks the archive with `tools/unpack_site.py` (regular files and directories only, paths that stay inside the destination, only the file types the privacy policy lists), applies the generated-site privacy scan, and pushes a fast-forward of the `pages` branch (generated static files only; see [Enforcement](enforcement.md#the-generated-website-the-pages-branch)). The token is handed to just the two steps that talk to GitHub. The site loads no web fonts and makes no request to a third party when it is read; a link you click leaves the site. The maintainer enables GitHub Pages in the repository settings (source: the `pages` branch, root folder); GitHub Pages for a private repository needs a paid plan, so it is normally enabled once the repository is public.

## Planned: configurator

A configurator that generates a variables file from answers is a possible later addition. It will be built on the generated schema (`schema/secure_vps.schema.json`) once the variables are stable, so it cannot drift from the roles.
