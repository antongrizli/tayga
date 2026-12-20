"""Check rendered links, theme assets and search under the GitHub Pages subpath."""

import json
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

ROOT = Path("site")
BASE = "https://antongrizli.github.io/tayga/"


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = []
        self.ids = set()
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            self.ids.add(values["id"])
        for attr in ("href", "src"):
            if values.get(attr):
                self.links.append(values[attr])


pages = {path: Page(path) for path in ROOT.rglob("index.html")}
index = json.loads((ROOT / "search/search_index.json").read_text(encoding="utf-8"))
indexed = {doc["location"].split("#")[0] for doc in index["docs"]}
errors = []
for path, page in pages.items():
    location = path.relative_to(ROOT).as_posix().removesuffix("index.html")
    if location not in indexed:
        errors.append(f"{path}: absent from search")
    for link in page.links:
        url = urlsplit(urljoin(BASE + location, link))
        if url.netloc != urlsplit(BASE).netloc:
            continue
        if not url.path.startswith(urlsplit(BASE).path):
            errors.append(f"{path}: outside project path: {link}")
            continue
        target = ROOT / unquote(url.path.removeprefix(urlsplit(BASE).path))
        if target.is_dir():
            target /= "index.html"
        if not target.is_file():
            errors.append(f"{path}: missing target: {link}")
        elif url.fragment and target in pages and unquote(url.fragment) not in pages[target].ids:
            errors.append(f"{path}: missing anchor: {link}")

if not pages or errors:
    raise SystemExit("\n".join(errors) or "No documentation pages found")
print(f"Verified links, assets and search coverage for {len(pages)} pages")
