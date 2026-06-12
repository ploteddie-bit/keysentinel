# KeySentinel

**A behavioral trust boundary for API keys and MCP tools.**

This repository holds a concept and reference architecture, published as a technical article for security and platform engineers. It explains a different way to answer a question the current tooling answers poorly: *does the code and the service behind my credential behave the way its vendor documented, and can I cut the line the instant it does not?*

The article walks through the problem (the credential is the new perimeter), the blind spots of today's static, package centric scanners, the core idea (using documented vendor behavior as ground truth), and a concrete inline inspection architecture: a closed cell with one inspected path in and out, a hold-inspect-release buffer, a fast deterministic egress filter, and a slower LLM judge that reasons against a knowledge base of vendor specifications and triggers a kill plus an incident report on deviation. It is explicit about what such a system can and cannot prove.

> Concept et architecture de référence pour vérifier que le code et le service derrière une clé API ou un outil MCP se comportent comme leur documentation le promet, et couper la connexion à la première dérive. L'article est disponible en 12 langues.

## Read the article

The article is published as static HTML in [`docs/`](docs/) and is available in 12 languages. When served (for example with GitHub Pages from the `docs/` folder), `index.html` redirects to the reader's preferred language and every page carries a language switcher.

| | | | |
| --- | --- | --- | --- |
| English (`en`) | Français (`fr`) | Español (`es`) | 简体中文 (`zh`) |
| हिन्दी (`hi`) | العربية (`ar`) | Português (`pt`) | Русский (`ru`) |
| 日本語 (`ja`) | Deutsch (`de`) | Bahasa Indonesia (`id`) | বাংলা (`bn`) |

The 12 languages were chosen among the most widely read worldwide, by a mix of native speakers and web presence.

## Repository layout

```
content/        Markdown source, one file per language (article.<lang>.md)
                article.en.md is the master; the others are translations.
docs/           Generated static site (served by GitHub Pages)
  index.html      language auto-redirect + manual picker
  <lang>.html     one page per language, with hreflang and a switcher
  assets/         style.css, favicon.svg
build.py        Dependency-free Markdown to HTML builder
```

## Build

The build has no third party dependencies. It reads every `content/article.*.md`, converts it with a small, scoped Markdown to HTML converter, and writes the pages into `docs/`.

```bash
python3 build.py
```

The translations are AI generated from the English master. For any language with high stakes, a native technical review is recommended before relying on it.

## Status and license

This is a published concept, not a product. It deliberately states the boundary of what the approach can prove (the path of use and the visible behavior of an API) versus what it cannot (what a remote vendor does with your data on its own servers).

Licensed under **Creative Commons Attribution NonCommercial NoDerivatives 4.0 International (CC BY-NC-ND 4.0)**. See [`LICENSE`](LICENSE).
