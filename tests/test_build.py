from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import build


ROOT = Path(__file__).resolve().parents[1]


class BuildTests(unittest.TestCase):
    def test_indented_heading_advances_parser(self):
        result = subprocess.run(
            [sys.executable, '-c', 'import build; print(build.md_to_html("Intro\\n  ## Title\\nEnd"))'],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=3,
        )
        self.assertEqual(result.stdout.splitlines(), ['<p>Intro</p>', '<h2>Title</h2>', '<p>End</p>'])

    def test_links_preserve_safe_destinations_and_formatting(self):
        self.assertEqual(build.inline('**[doc](guide.html?q=a&b=c)**'),
                         '<strong><a href="guide.html?q=a&amp;b=c" rel="noopener">doc</a></strong>')
        self.assertIn('href="https://example.org/a*b*&quot;q"', build.inline('[doc](https://example.org/a*b*"q)'))
        self.assertEqual(build.inline('`[doc](guide.html)`'), '<code>[doc](guide.html)</code>')

    def test_unsupported_or_ambiguous_links_are_plain_text(self):
        for target in ('file:note.txt', '//example.org', 'not a path', 'https://[', 'a\\b'):
            with self.subTest(target=target):
                self.assertEqual(build.inline(f'[doc]({target})'), 'doc')

    def test_rebuild_removes_only_retired_pages(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            content, output = root / 'content', root / 'docs'
            content.mkdir()
            for code in ('en', 'fr'):
                (content / f'article.{code}.md').write_text('# Title', encoding='utf-8')
            with patch.object(build, 'CONTENT', content), patch.object(build, 'OUT', output):
                self.assertEqual(build.main(), 0)
                self.assertTrue((output / 'fr.html').is_file())
                (output / 'assets').mkdir()
                for name in ('it.html', 'assets/style.css'):
                    (output / name).write_text('manual', encoding='utf-8')
                (content / 'article.fr.md').unlink()
                self.assertEqual(build.main(), 0)
                self.assertFalse((output / 'fr.html').exists())
                self.assertTrue((output / 'en.html').is_file())
                for name in ('it.html', 'assets/style.css'):
                    self.assertEqual((output / name).read_text(encoding='utf-8'), 'manual')