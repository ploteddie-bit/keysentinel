#!/usr/bin/env python3
"""
Build static, multilingual HTML pages from the Markdown articles in content/.

No third party dependencies: a small, deliberately scoped Markdown to HTML
converter that supports exactly the subset used by the articles (headings,
paragraphs, lists, ordered lists, blockquotes, fenced code, tables, inline
code, bold, italic, links, horizontal rules) plus a YAML-ish front matter.

Output goes to docs/ so it can be served directly by GitHub Pages.
"""

import html
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
CONTENT = ROOT / "content"
OUT = ROOT / "docs"

# Canonical display order and native names for the language switcher.
NATIVE = {
    "en": "English",
    "fr": "Français",
    "es": "Español",
    "zh": "简体中文",
    "hi": "हिन्दी",
    "ar": "العربية",
    "pt": "Português",
    "ru": "Русский",
    "ja": "日本語",
    "de": "Deutsch",
    "id": "Bahasa Indonesia",
    "bn": "বাংলা",
}
ORDER = ["en", "fr", "es", "zh", "hi", "ar", "pt", "ru", "ja", "de", "id", "bn"]
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
LANG_CODE = re.compile(r"[a-z]{2,3}(?:-[a-zA-Z0-9]{2,8})*")


def parse_front_matter(text):
    meta = {}
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            block = text[3:end].strip()
            body = text[end + 4:].lstrip("\n")
            for line in block.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip().strip('"').strip("'")
            return meta, body
    return meta, text


def safe_link(target):
    if (not target or target.startswith('//') or '\\' in target
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in target)):
        return False
    try:
        url = urlsplit(target)
        return not url.scheme or (url.scheme in {'http', 'https'} and bool(url.hostname))
    except ValueError:
        return False


def emphasis(escaped):
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return re.sub(r"\*([^*]+)\*", r"<em>\1</em>", escaped)


def inline(text):
    tokens = []

    def protect(match):
        code, label, target = match.groups()
        if code is not None:
            token = '<code>' + code + '</code>'
        else:
            token = emphasis(label)
            target = html.unescape(target)
            if safe_link(target):
                token = f'<a href="{html.escape(target, quote=True)}" rel="noopener">{token}</a>'
        tokens.append(token)
        return '<token>'

    escaped = html.escape(text, quote=False)
    marked = re.sub(r"`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)", protect, escaped)
    replacements = iter(tokens)
    return re.sub('<token>', lambda _: next(replacements), emphasis(marked))


def md_to_html(body):
    lines = body.split("\n")
    out = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        # fenced code block
        if stripped.startswith("```"):
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1  # skip closing fence
            code = html.escape("\n".join(buf), quote=False)
            out.append('<pre><code>' + code + "</code></pre>")
            continue

        # table (consecutive lines starting with '|')
        if stripped.startswith("|"):
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(lines[i].strip())
                i += 1

            def cells(r):
                r = r.strip()
                if r.startswith("|"):
                    r = r[1:]
                if r.endswith("|"):
                    r = r[:-1]
                return [c.strip() for c in r.split("|")]

            out.append("<table>")
            if rows:
                head = cells(rows[0])
                out.append("<thead><tr>" + "".join("<th>" + inline(c) + "</th>" for c in head) + "</tr></thead>")
                out.append("<tbody>")
                for r in rows[2:]:  # row 1 is the separator
                    out.append("<tr>" + "".join("<td>" + inline(c) + "</td>" for c in cells(r)) + "</tr>")
                out.append("</tbody>")
            out.append("</table>")
            continue

        # horizontal rule
        if stripped == "---":
            out.append("<hr>")
            i += 1
            continue

        # heading
        m = HEADING.match(stripped)
        if m:
            lvl = len(m.group(1))
            out.append(f"<h{lvl}>" + inline(m.group(2).strip()) + f"</h{lvl}>")
            i += 1
            continue

        # blockquote
        if stripped.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            out.append("<blockquote>" + inline(" ".join(buf)) + "</blockquote>")
            continue

        # unordered list
        if re.match(r"^[-*]\s+", stripped):
            buf = []
            while i < n and re.match(r"^[-*]\s+", lines[i].strip()):
                buf.append(re.sub(r"^[-*]\s+", "", lines[i].strip()))
                i += 1
            out.append("<ul>" + "".join("<li>" + inline(x) + "</li>" for x in buf) + "</ul>")
            continue

        # ordered list
        if re.match(r"^\d+\.\s+", stripped):
            buf = []
            while i < n and re.match(r"^\d+\.\s+", lines[i].strip()):
                buf.append(re.sub(r"^\d+\.\s+", "", lines[i].strip()))
                i += 1
            out.append("<ol>" + "".join("<li>" + inline(x) + "</li>" for x in buf) + "</ol>")
            continue

        # blank
        if stripped == "":
            i += 1
            continue

        # paragraph
        buf = []
        while i < n and lines[i].strip() != "" and not _is_block_start(lines[i].strip()):
            buf.append(lines[i].strip())
            i += 1
        out.append("<p>" + inline(" ".join(buf)) + "</p>")

    return "\n".join(out)


def _is_block_start(s):
    return (
        s.startswith("```")
        or s.startswith("|")
        or s == "---"
        or HEADING.match(s)
        or s.startswith(">")
        or re.match(r"^[-*]\s+", s)
        or re.match(r"^\d+\.\s+", s)
    )


def lang_switcher(current, available):
    opts = []
    for code in ORDER:
        if code in available:
            sel = " selected" if code == current else ""
            opts.append(f'<option value="{code}.html"{sel}>{NATIVE[code]}</option>')
    return (
        '<label class="langsel"><span class="visually-hidden">Language</span>'
        '<select onchange="if(this.value)location.href=this.value">'
        + "".join(opts)
        + "</select></label>"
    )


def hreflang_links(available):
    links = []
    for code in ORDER:
        if code in available:
            links.append(f'<link rel="alternate" hreflang="{code}" href="{code}.html">')
    links.append('<link rel="alternate" hreflang="x-default" href="en.html">')
    return "\n".join(links)


PAGE = """<!doctype html>
<html lang="{lang}" dir="{dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="color-scheme" content="dark">
<link rel="canonical" href="{lang}.html">
{hreflang}
<link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
<link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="site">
  <a class="brand" href="{lang}.html">
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#10B981" stroke-width="2" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
    <span>KeySentinel</span>
  </a>
  {switcher}
</header>
<main class="prose">
{content}
</main>
<footer class="site-foot">
  <p>KeySentinel, concept and reference architecture. Document available in {count} languages.</p>
</footer>
</body>
</html>
"""

INDEX = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KeySentinel, A Behavioral Trust Boundary for API Keys and MCP Tools</title>
<meta name="description" content="Concept and reference architecture for verifying that the code behind your API keys and MCP tools behaves as documented.">
<meta name="color-scheme" content="dark">
{hreflang}
<link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
<link rel="stylesheet" href="assets/style.css">
<script>
(function(){{
  var supported = {codes};
  var pref = (navigator.languages || [navigator.language || 'en']);
  for (var i=0;i<pref.length;i++){{
    var c = (pref[i]||'').slice(0,2).toLowerCase();
    if (supported.indexOf(c) !== -1){{ location.replace(c + '.html'); return; }}
  }}
  location.replace('en.html');
}})();
</script>
</head>
<body>
<main class="prose">
<h1>KeySentinel</h1>
<p>Choose a language:</p>
<ul class="lang-index">
{links}
</ul>
</main>
</body>
</html>
"""


def main():
    sources = sorted(CONTENT.glob("article.*.md"))
    if not sources:
        print("No content/article.*.md found", file=sys.stderr)
        return 1

    docs = {}
    for path in sources:
        code = path.stem.split(".")[-1]
        if not LANG_CODE.fullmatch(code):
            raise ValueError(f"Invalid article language: {code}")
        meta, body = parse_front_matter(path.read_text(encoding="utf-8"))
        docs[code] = {
            "title": meta.get("title", "KeySentinel"),
            "lang": meta.get("lang", code),
            "dir": meta.get("dir", "ltr"),
            "body": body,
        }

    available = [c for c in ORDER if c in docs] + [c for c in docs if c not in ORDER]
    OUT.mkdir(parents=True, exist_ok=True)

    for code, d in docs.items():
        content = md_to_html(d["body"])
        # plain text description from the blockquote / first paragraph
        desc = re.sub(r"<[^>]+>", "", content)
        desc = re.sub(r"\s+", " ", desc).strip()[:160]
        page = PAGE.format(
            lang=html.escape(d["lang"], quote=True),
            dir=html.escape(d["dir"], quote=True),
            title=html.escape(d["title"]),
            desc=html.escape(desc, quote=True),
            hreflang=hreflang_links(available),
            switcher=lang_switcher(code, available),
            content=content,
            count=len(available),
        )
        (OUT / f"{code}.html").write_text(page, encoding="utf-8")

    # index with auto language redirect
    links = "\n".join(
        f'<li><a href="{c}.html" lang="{c}">{NATIVE.get(c, c)}</a></li>'
        for c in available
    )
    codes = "[" + ",".join(f'"{c}"' for c in available) + "]"
    (OUT / "index.html").write_text(
        INDEX.format(hreflang=hreflang_links(available), links=links, codes=codes),
        encoding="utf-8",
    )

    manifest = OUT / '.generated-languages'
    previous = set(manifest.read_text(encoding='utf-8').splitlines()) if manifest.exists() else set()
    for retired in previous.difference(docs):
        if LANG_CODE.fullmatch(retired):
            (OUT / f'{retired}.html').unlink(missing_ok=True)
    manifest.write_text(''.join(f'{code}\n' for code in sorted(docs)), encoding='utf-8')

    print(f"Built {len(docs)} language pages + index into {OUT}")
    print("Languages:", ", ".join(available))
    return 0


if __name__ == "__main__":
    sys.exit(main())
