"""Check the exact public file list and local links without making requests."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


SITE = Path(__file__).resolve().parents[2] / "docs"
PUBLIC = {
    "benchmarks.html", "benchmarks.css", "benchmarks.js",
    "mir4ge-v0.1.4-benchmark.zip", "mir4ge-v0.1.4.csv",
    ".nojekyll", "index.html", "configuration.html", "site.css", "reference.css",
    "copy.js", "horizon.js", "reference.js", "replay.js", "replay.mp3", "sun.svg",
}


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "id":
                if value in self.ids:
                    raise SystemExit(f"Duplicate HTML id: {value}")
                self.ids.add(value)
            if name in ("href", "src") and value:
                self.urls.append(value)


def check():
    paths = {p.name: p for p in SITE.iterdir()}
    if paths.keys() != PUBLIC:
        raise SystemExit(f"Unexpected or missing Pages files: {sorted(paths.keys() ^ PUBLIC)}")
    for path in paths.values():
        if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
            raise SystemExit(f"Only regular files may be published: {path.name}")
        if path.name != ".nojekyll" and not path.stat().st_size:
            raise SystemExit(f"Empty asset: {path.name}")

    pages = {name: Page(p) for name, p in paths.items() if p.suffix == ".html"}
    for name, page in pages.items():
        for url in page.urls:
            link = urlsplit(url)
            if link.scheme == "https" and link.netloc:
                continue
            target = "index.html" if link.path == "./" else link.path or name
            if link.scheme or link.netloc or target not in PUBLIC:
                raise SystemExit(f"Unexpected URL in {name}: {url}")
            if link.fragment and (target not in pages or link.fragment not in pages[target].ids):
                raise SystemExit(f"Broken anchor in {name}: {url}")
    print(f"Checked {len(paths)} Pages files and {sum(len(p.urls) for p in pages.values())} links")


if __name__ == "__main__":
    check()
