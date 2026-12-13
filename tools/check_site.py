#!/usr/bin/env python3
"""Checks the BUILT documentation site, not the Markdown: the problems below do not break the build, so only the rendered output can reveal them.

  python3 tools/check_site.py [SITE_DIR] [--docs DOCS_DIR]

1. Fenced code blocks: every fence in a Markdown page must become a <pre> block in the built page. Without the right Markdown extensions a fence is not parsed,
   and a command block is shown as one wrapped line of inline code that starts with the language name.
2. No inline <code> may hold a line break or start with a fence language word followed by a line break.
3. Diagrams: each .diagram holds a light and a dark variant, the images exist, the visible variant has a description and the hidden one has none,
   and the stylesheet that picks the variant from the site's theme toggle is shipped.
4. No third-party resource is loaded (scripts, styles, fonts, images, frames): the site makes no request to anyone but itself. Links a reader clicks are fine.
Exits 1 and lists every problem when any check fails.
"""
import argparse
import os
import re
import sys
from html.parser import HTMLParser

FENCE = re.compile(r"^\s*(```+|~~~+)")
LANGUAGE_WORDS = ("bash", "sh", "shell", "yaml", "yml", "text", "python", "json", "console", "ini", "toml", "diff")
LOADED_LINK_RELS = {"stylesheet", "preload", "prefetch", "modulepreload", "icon", "shortcut", "apple-touch-icon", "manifest"}
EXTERNAL = re.compile(r"^(https?:)?//", re.I)


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pre = 0
        self.stack = []
        self.inline_code = []
        self.code_text = None
        self.resources = []
        self.diagrams = []
        self._diagram = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.stack.append(tag)
        if tag == "pre":
            self.pre += 1
        if tag == "code":
            self.code_text = []
        if tag == "div" and "diagram" in (a.get("class") or "").split():
            self._diagram = {"links": {}, "images": []}
            self.diagrams.append(self._diagram)
        if self._diagram is not None:
            if tag == "a":
                for variant in ("diagram-light", "diagram-dark"):
                    if variant in (a.get("class") or "").split():
                        self._diagram["links"][variant] = a
            if tag == "img":
                self._diagram["images"].append(a)
        for attr in ("src", "href", "data", "poster", "srcset"):
            value = a.get(attr)
            if not value:
                continue
            loads = tag in ("script", "img", "iframe", "source", "video", "audio", "embed", "object") or (
                tag == "link" and LOADED_LINK_RELS & set((a.get("rel") or "").lower().split()))
            if loads and EXTERNAL.match(value.strip()):
                self.resources.append(f"<{tag} {attr}>")

    def handle_endtag(self, tag):
        if tag == "code" and self.code_text is not None:
            if "pre" not in self.stack[:-1]:
                self.inline_code.append("".join(self.code_text))
            self.code_text = None
        if tag == "div" and self._diagram is not None:
            self._diagram = None
        while self.stack and self.stack.pop() != tag:
            pass

    def handle_data(self, data):
        if self.code_text is not None:
            self.code_text.append(data)


def fences_in(path):
    count, inside, marker = 0, False, ""
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = FENCE.match(line)
            if not m:
                continue
            fence = m.group(1)
            if not inside:
                inside, marker, count = True, fence[0], count + 1
            elif fence[0] == marker:
                inside = False
    return count


def page_for(site, docs, md_path):
    rel = os.path.relpath(md_path, docs).replace(os.sep, "/")
    stem = rel[:-3]
    if stem in ("index", "README"):
        return os.path.join(site, "index.html")
    if stem.endswith("/index") or stem.endswith("/README"):
        return os.path.join(site, *stem.split("/")[:-1], "index.html")
    return os.path.join(site, *stem.split("/"), "index.html")


def check(site, docs):
    problems = []
    for root, _, files in os.walk(docs):
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            md = os.path.join(root, name)
            html = page_for(site, docs, md)
            label = os.path.relpath(md, docs).replace(os.sep, "/")
            if not os.path.exists(html):
                problems.append(f"{label}: no built page")
                continue
            parser = Page()
            with open(html, encoding="utf-8") as fh:
                parser.feed(fh.read())
            expected = fences_in(md)
            if parser.pre != expected:
                problems.append(f"{label}: {expected} fenced code block(s) in the Markdown but {parser.pre} <pre> block(s) in the built page")
            for code in parser.inline_code:
                first = code.split("\n", 1)[0].strip().lower()
                if "\n" in code.strip() or (first in LANGUAGE_WORDS and "\n" in code):
                    problems.append(f"{label}: a fenced block was rendered as inline code ({code.strip()[:40]!r}...)")
            for resource in parser.resources:
                problems.append(f"{label}: loads a third-party resource {resource}")
            for number, diagram in enumerate(parser.diagrams, 1):
                where = f"{label}: diagram {number}"
                light, dark = diagram["links"].get("diagram-light"), diagram["links"].get("diagram-dark")
                if not light or not dark:
                    problems.append(f"{where}: needs both a diagram-light and a diagram-dark variant")
                    continue
                if len(diagram["images"]) != 2:
                    problems.append(f"{where}: expected two images")
                    continue
                if not (diagram["images"][0].get("alt") or "").strip():
                    problems.append(f"{where}: the light (visible) image has no description")
                if (diagram["images"][1].get("alt") or "").strip():
                    problems.append(f"{where}: the dark image repeats the description (it is the same diagram)")
                for image in diagram["images"]:
                    target = os.path.normpath(os.path.join(os.path.dirname(html), image.get("src", "")))
                    if not os.path.exists(target):
                        problems.append(f"{where}: image {image.get('src')} does not exist in the built site")
    css = os.path.join(site, "assets", "stylesheets", "extra.css")
    if not os.path.exists(css):
        problems.append("assets/stylesheets/extra.css is not in the built site")
    else:
        with open(css, encoding="utf-8") as fh:
            text = fh.read()
        if 'data-md-color-scheme="slate"' not in text or ".diagram-dark" not in text:
            problems.append("extra.css does not switch the diagram variant with the site's theme")
    for root, _, files in os.walk(site):
        for name in files:
            if name.endswith(".css"):
                with open(os.path.join(root, name), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for m in re.finditer(r"url\(\s*['\"]?(https?:)?//", text):
                    problems.append(f"{os.path.relpath(os.path.join(root, name), site)}: loads a third-party resource through url()")
                    break
                if re.search(r"@import\s+(url\()?\s*['\"]?(https?:)?//", text):
                    problems.append(f"{os.path.relpath(os.path.join(root, name), site)}: imports a third-party stylesheet")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("site_dir", nargs="?", default="site", metavar="SITE_DIR")
    ap.add_argument("--docs", default="docs")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.site_dir):
        print(f"site check FAILED: {args.site_dir} does not exist (build the site first)", file=sys.stderr)
        return 2
    problems = check(args.site_dir, args.docs)
    for problem in problems:
        print(f"site check: {problem}", file=sys.stderr)
    if problems:
        print(f"site check FAILED: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("site check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
