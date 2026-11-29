"""Run the actual applications page with hostile text in an isolated headless browser.

Usage: python3 tests/browser_regressions.py [--chrome /path/to/chrome]
Requires the web dependencies installed under var/www/node_modules.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    """Render real DataTables columns and ensure user text never becomes executable HTML."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium"))
    args = parser.parse_args()
    if not args.chrome:
        parser.error("Chrome or Chromium is required")
    root = Path(__file__).resolve().parents[1]
    page = (root / "var/www/ufastauthd3/portals/admin/applications.html").read_text()
    scripts = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
    # Harmless marker: a vulnerable renderer executes this image error handler.
    hostile = '<img src="missing" onerror="window.xssExecuted=true">'
    row = {
        "appName": "test",
        "appDescription": hostile,
        "registeredAccounts": 1,
        "DT_RowData": {"appCreatorDisplayName": hostile, "appCreatorAccountUUID": "user"},
    }
    response = json.dumps({"data": [row], "draw": 1, "recordsTotal": 1, "recordsFiltered": 1})
    html = '<!doctype html><html><body><span id="apptitle"></span><span id="pageDescription"></span>'
    html += '<span id="mainview-application-directory-link"></span>'
    html += '<table id="applicationsTable"><thead><tr>' + "<th></th>" * 5 + '</tr></thead></table><pre id="result">WAITING</pre>'
    for library in ("jquery/dist/jquery.js", "datatables.net/js/dataTables.js"):
        path = root / "var/www/node_modules" / library
        if not path.exists():
            parser.error("Install the var/www npm dependencies before running this test")
        html += '<script src="' + path.as_uri() + '"></script>'
    html += '''<script>
    window.errors = [];
    window.onerror = function (message) {window.errors.push(message);};
    $.ajaxTransport('+*', function () {
        return {send: function (headers, complete) {
            complete(200, 'OK', {text: RESPONSE}, 'Content-Type: application/json');
        }, abort: function () {}};
    });
    </script>'''.replace("RESPONSE", json.dumps(response))
    branding = root / "var/www/ufastauthd3/global/local/js/application-branding.js"
    html += '<script src="' + branding.as_uri() + '"></script>'
    html += "<script>" + scripts + "</script>"
    html += '''<script>
    setTimeout(function () {
        const cells = document.querySelectorAll('#applicationsTable tbody td');
        const safe = !window.xssExecuted && window.errors.length === 0 &&
            cells.length === 5 && cells[1].textContent === HOSTILE &&
            cells[3].textContent === HOSTILE &&
            !document.querySelector('#applicationsTable tbody img');
        document.getElementById('result').textContent = safe ? 'PASS' : 'FAIL';
    }, 100);
    </script></body></html>'''.replace("HOSTILE", json.dumps(hostile))
    with tempfile.TemporaryDirectory(prefix="ufastauthd3-browser-") as temp:
        fixture = Path(temp) / "fixture.html"
        fixture.write_text(html)
        result = subprocess.run([
            args.chrome, "--headless", "--no-sandbox", "--disable-gpu", "--allow-file-access-from-files",
            "--user-data-dir=" + str(Path(temp) / "profile"), "--virtual-time-budget=1000",
            "--dump-dom", fixture.as_uri(),
        ], capture_output=True, text=True, timeout=30, check=True)
        if '<pre id="result">PASS</pre>' not in result.stdout:
            raise RuntimeError("Applications page executed or misrendered untrusted text")
    print("Browser regression passed: descriptions and display names remain plain text")


if __name__ == "__main__":
    main()
