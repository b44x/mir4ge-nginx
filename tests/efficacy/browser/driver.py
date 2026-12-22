"""Browser driver of the efficacy benchmark (runs in the browser container).

  python3 driver.py chromium|firefox|webkit
Reads one JSON scenario per line on stdin and prints one JSON result per
line: the requests the browser sent to victim.test (Fetch Metadata only),
and the outcome of the probes after the scenario.
"""
import json
import sys
import time

from playwright.sync_api import Error as PwError
from playwright.sync_api import sync_playwright

FETCH = ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user")


def goto(page, url, timeout=15000):
    try:
        r = page.goto(url, wait_until="load", timeout=timeout)
        return r.status if r else None
    except PwError as e:
        return "error: " + str(e).split("\n")[0][:80]


def run(browser, cmd):
    ctx = browser.new_context(ignore_https_errors=True)
    page = ctx.new_page()
    seen = []
    page.on("request", lambda r: seen.append(r) if r.url.startswith("https://victim.test/") else None)
    steps = []
    for st in cmd["steps"]:
        if "goto" in st:
            steps.append(goto(page, st["goto"]))
        elif "click" in st:
            try:
                with page.expect_navigation(timeout=15000):
                    page.click(st["click"])
                steps.append("clicked")
            except PwError as e:
                steps.append("error: " + str(e).split("\n")[0][:80])
    page.wait_for_timeout(cmd.get("settle_ms", 800))
    reqs = []
    for r in seen:
        try:
            h = r.all_headers()
            reqs.append({k: h.get(k) for k in FETCH} | {"type": r.resource_type})
        except PwError:
            reqs.append({"type": r.resource_type})
    probes = {"visitor": goto(page, "https://victim.test/?probe=visitor", 8000)}
    ctx2 = browser.new_context(ignore_https_errors=True)
    probes["second"] = goto(ctx2.new_page(), "https://victim.test/?probe=second", 8000)
    ctx2.close()
    ctx.close()
    return {"id": cmd["id"], "steps": steps, "requests": reqs, "probes": probes}


def main():
    name = sys.argv[1]
    with sync_playwright() as pw:
        browser = getattr(pw, name).launch()
        print(json.dumps({"ready": name, "version": browser.version}), flush=True)
        for line in sys.stdin:
            print(json.dumps(run(browser, json.loads(line))), flush=True)
        browser.close()


if __name__ == "__main__":
    main()
