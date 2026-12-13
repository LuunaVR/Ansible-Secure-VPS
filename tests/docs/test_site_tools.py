"""The documentation site tools: the rendered-output check (it must catch the failures the build itself does not report) and the safe unpacking of the
site artifact in the publishing stage (it must refuse anything that is not plain static content)."""
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import check_site  # noqa: E402
import unpack_site  # noqa: E402

CSS = '[data-md-color-scheme="slate"] .diagram .diagram-light { display: none; }\n.diagram .diagram-dark { display: none; }\n'
DIAGRAM = ('<div class="diagram"><a class="diagram-light" href="d-light.png"><img src="d-light.png" alt="A described diagram"></a>'
           '<a class="diagram-dark" href="d-dark.png" aria-hidden="true" tabindex="-1"><img src="d-dark.png" alt=""></a></div>')


class SiteCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.docs = os.path.join(self.tmp.name, "docs")
        self.built = os.path.join(self.tmp.name, "site")
        os.makedirs(self.docs)
        os.makedirs(os.path.join(self.built, "assets", "stylesheets"))
        self.write(os.path.join(self.built, "assets", "stylesheets", "extra.css"), CSS)

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(path, text, binary=False):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8", "newline": "\n"})) as fh:
            fh.write(text)

    def page(self, md, html, name="guide"):
        self.write(os.path.join(self.docs, name + ".md"), md)
        self.write(os.path.join(self.built, name, "index.html"), f"<html><body><article>{html}</article></body></html>")
        return check_site.check(self.built, self.docs)

    def test_a_correctly_rendered_page_passes(self):
        md = "# T\n\n```bash\nsudo apt-get update\n```\n\n- item\n\n  ~~~yaml\n  a: 1\n  ~~~\n"
        html = "<pre><code>sudo apt-get update\n</code></pre><ul><li><pre><code>a: 1\n</code></pre></li></ul><p>some <code>inline</code> code</p>"
        self.assertEqual(self.page(md, html), [])

    def test_fences_that_were_not_parsed_are_reported_even_though_the_build_succeeded(self):
        # exactly what a missing fenced-code extension produces: the whole block becomes one inline code element that starts with the language name
        problems = self.page("```bash\nsudo apt-get update\nsudo apt-get install -y x\n```\n", "<p><code>bash\nsudo apt-get update\nsudo apt-get install -y x</code></p>")
        self.assertTrue(any("1 fenced code block(s) in the Markdown but 0 <pre>" in p for p in problems), problems)
        self.assertTrue(any("rendered as inline code" in p for p in problems), problems)

    def test_a_fence_count_mismatch_is_reported(self):
        problems = self.page("```sh\na\n```\n\n```sh\nb\n```\n", "<pre><code>a\n</code></pre>")
        self.assertTrue(any("2 fenced code block(s)" in p for p in problems), problems)

    def test_a_missing_page_is_reported(self):
        self.write(os.path.join(self.docs, "orphan.md"), "text\n")
        self.assertTrue(any("no built page" in p for p in check_site.check(self.built, self.docs)))

    def test_diagrams_need_both_variants_a_description_and_existing_images(self):
        for name in ("d-light.png", "d-dark.png"):
            self.write(os.path.join(self.built, "guide", name), b"x", binary=True)
        self.assertEqual(self.page("text\n", DIAGRAM), [])
        self.assertTrue(any("both" in p for p in self.page("text\n", DIAGRAM.replace('class="diagram-dark"', 'class="other"'))))
        self.assertTrue(any("no description" in p for p in self.page("text\n", DIAGRAM.replace('alt="A described diagram"', 'alt=""'))))
        self.assertTrue(any("repeats the description" in p for p in self.page("text\n", DIAGRAM.replace('alt=""', 'alt="again"'))))
        os.remove(os.path.join(self.built, "guide", "d-dark.png"))
        self.assertTrue(any("does not exist" in p for p in self.page("text\n", DIAGRAM)))

    def test_the_stylesheet_must_switch_the_diagram_with_the_sites_own_theme(self):
        self.write(os.path.join(self.built, "assets", "stylesheets", "extra.css"), "@media (prefers-color-scheme: dark) { .diagram-dark { display: block; } }\n")
        self.assertTrue(any("theme" in p for p in self.page("text\n", "<p>x</p>")))
        os.remove(os.path.join(self.built, "assets", "stylesheets", "extra.css"))
        self.assertTrue(any("not in the built site" in p for p in self.page("text\n", "<p>x</p>")))

    def test_third_party_resources_are_reported_but_links_and_the_canonical_address_are_not(self):
        for bad in ('<script src="https://cdn.example.com/x.js"></script>', '<link rel="stylesheet" href="//fonts.example.com/css">',
                    '<img src="http://tracker.example.com/p.gif" alt="">', '<iframe src="https://example.com/embed"></iframe>'):
            self.assertTrue(any("third-party" in p for p in self.page("text\n", bad)), bad)
        self.assertEqual(self.page("text\n", '<a href="https://github.com/x/y">a link</a><link rel="canonical" href="https://example.github.io/p/">'), [])

    def test_stylesheets_may_not_pull_in_remote_files(self):
        self.write(os.path.join(self.built, "assets", "stylesheets", "extra.css"), CSS + "@import url('https://fonts.example.com/css');\n")
        self.assertTrue(any("imports a third-party" in p for p in self.page("text\n", "<p>x</p>")))
        self.write(os.path.join(self.built, "assets", "stylesheets", "extra.css"), CSS + "body { background: url(https://example.com/x.png); }\n")
        self.assertTrue(any("through url()" in p for p in self.page("text\n", "<p>x</p>")))

    def test_the_command_reports_failure_with_the_exit_code(self):
        self.page("```sh\na\n```\n", "<p><code>sh\na</code></p>")
        self.assertEqual(check_site.main([self.built, "--docs", self.docs]), 1)
        self.assertEqual(check_site.main([os.path.join(self.tmp.name, "missing")]), 2)

    def test_index_and_readme_pages_map_to_the_right_html(self):
        self.assertEqual(check_site.page_for("s", "d", os.path.join("d", "index.md")), os.path.join("s", "index.html"))
        self.assertEqual(check_site.page_for("s", "d", os.path.join("d", "decisions", "README.md")), os.path.join("s", "decisions", "index.html"))
        self.assertEqual(check_site.page_for("s", "d", os.path.join("d", "a", "b.md")), os.path.join("s", "a", "b", "index.html"))


class UnpackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dest = os.path.join(self.tmp.name, "out")
        self.extensions = {".html", ".css", ".js", ".png"}

    def tearDown(self):
        self.tmp.cleanup()

    def archive(self, *members):
        path = os.path.join(self.tmp.name, "site.tar")
        with tarfile.open(path, "w") as tar:
            for info, data in members:
                tar.addfile(info, io.BytesIO(data) if data is not None else None)
        return path

    @staticmethod
    def file(name, data=b"x"):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        return info, data

    @staticmethod
    def special(name, kind, linkname=""):
        info = tarfile.TarInfo(name)
        info.type = kind
        info.linkname = linkname
        return info, None

    def refused(self, *members):
        with self.assertRaises((SystemExit, ValueError)):
            unpack_site.unpack(self.archive(*members), self.dest, self.extensions)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "evil")))

    def test_a_plain_site_is_unpacked(self):
        directory = tarfile.TarInfo("sub")
        directory.type = tarfile.DIRTYPE
        count = unpack_site.unpack(self.archive((directory, None), self.file("index.html"), self.file("sub/a.css"), self.file("./b.js")), self.dest, self.extensions)
        self.assertEqual(count, 3)
        self.assertTrue(os.path.exists(os.path.join(self.dest, "sub", "a.css")))
        self.assertTrue(os.path.exists(os.path.join(self.dest, "b.js")))

    def test_links_special_files_and_escaping_paths_are_refused(self):
        self.refused(self.file("index.html"), self.special("link.html", tarfile.SYMTYPE, "/etc/passwd"))
        self.refused(self.special("hard.html", tarfile.LNKTYPE, "index.html"))
        self.refused(self.special("dev.html", tarfile.CHRTYPE))
        self.refused(self.file("../evil/x.html"))
        self.refused(self.file("a/../../evil/x.html"))
        self.refused(self.file("/abs/x.html"))
        self.refused(self.file("C:/x.html"))
        self.refused(self.file("a\\b.html"))

    def test_only_the_web_file_types_of_the_policy_are_accepted(self):
        self.refused(self.file("run.py"))
        self.refused(self.file("script.sh"))
        self.refused(self.file("noextension"))
        self.refused(self.file("LICENSE.sh"))
        self.refused(self.file("license"))  # names are exact, not case-insensitive

    def test_the_generator_licence_notice_and_nojekyll_are_accepted_by_exact_name(self):
        count = unpack_site.unpack(self.archive(self.file("assets/javascripts/LICENSE"), self.file(".nojekyll"), self.file("index.html")),
                                   self.dest, self.extensions)
        self.assertEqual(count, 3)
        self.assertTrue(os.path.exists(os.path.join(self.dest, "assets", "javascripts", "LICENSE")))

    def test_limits_apply(self):
        original = unpack_site.MAX_BYTES
        unpack_site.MAX_BYTES = 10
        try:
            self.refused(self.file("big.html", b"x" * 11))
        finally:
            unpack_site.MAX_BYTES = original

    def test_a_non_empty_destination_is_refused(self):
        os.makedirs(self.dest)
        with open(os.path.join(self.dest, "old.html"), "w") as fh:
            fh.write("old")
        with self.assertRaises(SystemExit):
            unpack_site.unpack(self.archive(self.file("index.html")), self.dest, self.extensions)

    def test_the_policy_decides_the_extensions_and_an_empty_list_refuses_everything(self):
        policy = os.path.join(self.tmp.name, "policy.json")
        with open(policy, "w") as fh:
            json.dump({"generated_site_extensions": [".HTML", ".css"]}, fh)
        self.assertEqual(unpack_site.allowed_extensions(policy), {".html", ".css"})
        with open(policy, "w") as fh:
            json.dump({}, fh)
        with self.assertRaises(SystemExit):
            unpack_site.allowed_extensions(policy)

    def test_the_real_policy_allows_the_files_the_site_is_built_from(self):
        extensions = unpack_site.allowed_extensions(os.path.join(os.path.dirname(__file__), "..", "..", ".privacy-policy.json"))
        for needed in (".html", ".css", ".js", ".png"):
            self.assertIn(needed, extensions)


if __name__ == "__main__":
    unittest.main()
