"""Check relative links and anchors in the Markdown guides, as GitHub resolves them."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDES = ["README.md", "UPGRADING.md", "TROUBLESHOOTING.md", "CONTRIBUTING.md", "SECURITY.md", "examples/README.md",
          "contrib/prometheus/README.md", "contrib/fail2ban/README.md", "tests/efficacy/README.md"]
OWN = "https://github.com/b44x/mir4ge-nginx/blob/main/"


def text(path):
    # code is not Markdown: a "# comment" in it is no heading
    return re.sub(r"^ *```.*?^ *```", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)


def anchors(path):
    found = set()
    for title in re.findall(r"^#+ (.+)$", text(path), re.M):
        slug = re.sub(r"[^\w\- ]", "", re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title).lower()).replace(" ", "-")
        name, n = slug, 0
        while name in found:
            n += 1
            name = f"{slug}-{n}"
        found.add(name)
    return found


def check():
    count = 0
    for guide in GUIDES:
        path = ROOT / guide
        for url in re.findall(r"\]\(([^)\s]+)\)", text(path)):
            if url.startswith(OWN):
                base, url = ROOT, url[len(OWN):]
            elif re.match(r"[a-z]+:", url):
                continue
            else:
                base = path.parent
            name, _, fragment = url.partition("#")
            target = (base / name).resolve() if name else path
            if not target.exists() or ROOT not in [target, *target.parents]:
                raise SystemExit(f"Broken link in {guide}: {url}")
            if fragment:
                page = target / "README.md" if target.is_dir() else target
                if fragment not in anchors(page):
                    raise SystemExit(f"Broken anchor in {guide}: {url}")
            count += 1
    print(f"Checked {count} links between {len(GUIDES)} guides")


if __name__ == "__main__":
    check()
