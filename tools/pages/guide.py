"""Keep GitHub Markdown usable on Pages without publishing internal work notes."""

from pathlib import Path
import posixpath
import re
from urllib.parse import urlsplit


def _pages(items):
    for item in items:
        for target in item.values():
            if isinstance(target, str):
                yield target
            else:
                yield from _pages(target)


def on_files(files, config, **kwargs):
    # Publish only the navigation tree, its examples and the site's own assets.
    included = set(_pages(config.nav))
    for file in list(files):
        path = file.src_uri
        if file.src_dir != config.docs_dir or path in included or path.startswith("assets/pages/"):
            continue
        if path in {"release-signing.pub", "clat/clat1.png"}:
            continue
        if path.endswith(".conf") and posixpath.dirname(path) + "/README.md" in included:
            continue
        files.remove(file)


def on_page_markdown(markdown, page, config, files, **kwargs):
    """Point references outside the published guide to the repository."""
    def resolve(match):
        link = match.group(1)
        url = urlsplit(link)
        if url.scheme or url.netloc or not url.path:
            return match.group()
        path = posixpath.normpath(posixpath.join(posixpath.dirname(page.file.src_uri), url.path))
        if files.get_file_from_path(path):
            return match.group()
        target = posixpath.normpath(posixpath.join("docs", path))
        if target.startswith("../") or not Path(target).is_file():
            return match.group()  # Let strict link validation report the missing target.
        anchor = "#" + url.fragment if url.fragment else ""
        return f"]({config.repo_url}/blob/main/{target}{anchor})"

    return re.sub(r"\]\(([^\s)]+)\)", resolve, markdown)
