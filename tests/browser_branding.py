"""Exercise application image previews, nullable writes and stale callbacks in Chrome."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    """Run the actual branding editor and shared renderer without external requests."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium"))
    args = parser.parse_args()
    if not args.chrome:
        parser.error("Chrome or Chromium is required")
    root = Path(__file__).resolve().parents[1]
    web = root / "var/www/ufastauthd3"
    editor = web / "portals/admin/includes/applications/edit/inc.application.branding.html"
    jquery = root / "var/www/node_modules/jquery/dist/jquery.js"
    if not jquery.exists():
        parser.error("Install the var/www npm dependencies before running this test")
    html = '<!doctype html><html><head><meta charset="utf-8">'
    for script in (jquery, web / "global/local/js/application-branding.js"):
        html += '<script src="' + script.as_uri() + '"></script>'
    html += '</head><body><span id="editApplicationIcon"></span><img id="loginLogo" hidden>'
    html += '<pre id="result">WAITING</pre><script>let currentApplication = "A";</script>'
    html += editor.read_text().replace(
        'src="assets/js/application-branding-editor.js"',
        'src="' + (web / "portals/admin/assets/js/application-branding-editor.js").as_uri() + '"',
    )
    html += r'''<script>
    window.errors = [];
    window.onerror = message => { window.errors.push(message); };
    window.showTextToastSuccess = () => {};
    window.commonFunctionError = () => {};
    $.fn.dataTable = {isDataTable: () => false};
    const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL1sAAAAASUVORK5CYII=';
    const root = document.getElementById('applicationBrandingEditor');
    const save = root.querySelector('[data-save]');
    const discard = root.querySelector('[data-discard]');
    const requests = [];
    let stored = {icon: null, logo: png};
    $.ajax = options => { requests.push(options); };

    /** @brief Identify a failed behavior without relying on the test runner's console. */
    function check(condition, message) {
        if (!condition) {
            throw new Error(message);
        }
    }
    /** @brief Wait for real browser image decoding or file reading to settle. */
    async function waitFor(predicate) {
        for (let attempt = 0; attempt < 100; attempt++) {
            if (predicate()) {
                return;
            }
            await new Promise(resolve => setTimeout(resolve, 10));
        }
        throw new Error('Asynchronous image operation did not finish');
    }
    /** @brief Select an actual File so the production FileReader and image decoder run. */
    function choose(file) {
        const input = root.querySelector('[data-file="icon"]');
        const transfer = new DataTransfer();
        transfer.items.add(file);
        input.files = transfer.files;
        input.dispatchEvent(new Event('change'));
    }

    (async () => {
        applicationBrandingEditor.load('A', stored);
        check(save.disabled && discard.disabled, 'Loaded editor appears dirty');
        await waitFor(() => !root.querySelector('[data-preview="logo"]').hidden);
        check(root.querySelector('[data-preview="icon"]').hidden, 'Null icon has a preview');
        root.querySelector('[data-remove="logo"]').click();
        check(!save.disabled, 'Removing logo does not enable saving');
        applicationBrandingEditor.refresh('A', stored, applicationBrandingEditor.getVersion());
        check(!save.disabled, 'Details refresh discarded pending image changes');
        discard.click();
        check(save.disabled && !root.querySelector('[data-remove="logo"]').disabled, 'Discard did not restore saved logo');
        root.querySelector('[data-remove="logo"]').click();
        save.click();
        check(requests.length === 1, 'Save did not issue one request');
        const removal = JSON.parse(requests[0].data);
        check(removal.appName === 'A' && removal.branding.logo === null && !Object.hasOwn(removal.branding, 'icon'), 'Removal lost null/omitted distinction');
        check(root.querySelector('fieldset').disabled, 'Save permits duplicate writes');
        stored = {...stored, ...removal.branding};
        const oldVersion = applicationBrandingEditor.getVersion();
        requests.shift().success(stored);
        applicationBrandingEditor.refresh('A', {icon: png, logo: png}, oldVersion);
        check(save.disabled && root.querySelector('[data-preview="logo"]').hidden, 'Saved removal was not applied');

        const bytes = Uint8Array.from(atob(png.split(',')[1]), character => character.charCodeAt(0));
        choose(new File([bytes], 'icon.png', {type: 'image/png'}));
        await waitFor(() => root.getAttribute('aria-busy') === 'false');
        check(!save.disabled, 'Valid upload did not enable save');
        await waitFor(() => !root.querySelector('[data-preview="icon"]').hidden);
        save.click();
        const upload = JSON.parse(requests[0].data);
        check(upload.branding.icon === png && !Object.hasOwn(upload.branding, 'logo'), 'Upload corrupted bytes or overwrote logo');
        stored = {...stored, ...upload.branding};
        requests.shift().success(stored);

        choose(new File(['<svg/>'], 'icon.svg', {type: 'image/svg+xml'}));
        await waitFor(() => root.getAttribute('aria-busy') === 'false');
        check(save.disabled && root.querySelector('[data-feedback]').textContent.includes('PNG'), 'SVG was accepted');
        choose(new File([new Uint8Array(65537)], 'big.png', {type: 'image/png'}));
        await waitFor(() => root.getAttribute('aria-busy') === 'false');
        check(save.disabled, 'Oversized icon was accepted');
        choose(new File(['invalid'], 'bad.png', {type: 'image/png'}));
        await waitFor(() => root.getAttribute('aria-busy') === 'false');
        check(save.disabled, 'Undecodable raster was accepted');

        // A file read and a successful save from application A must never populate application B.
        choose(new File([bytes], 'icon.png', {type: 'image/png'}));
        currentApplication = 'B';
        applicationBrandingEditor.load('B', {});
        await new Promise(resolve => setTimeout(resolve, 100));
        check(save.disabled && root.querySelector('[data-preview="icon"]').hidden, 'Stale file read crossed applications');
        currentApplication = 'A';
        applicationBrandingEditor.load('A', stored);
        root.querySelector('[data-remove="icon"]').click();
        save.click();
        currentApplication = 'B';
        applicationBrandingEditor.load('B', {});
        requests.shift().success({icon: png, logo: png});
        check(save.disabled && root.querySelector('[data-preview="icon"]').hidden, 'Stale save crossed applications');

        for (const invalid of [null, 'https://example.org/icon.png', 'javascript:alert(1)', 'data:image/svg+xml;base64,PHN2Zz4=']) {
            check(!applicationBrandingUI.createIcon(invalid).querySelector('img'), 'Renderer accepted an unsafe URL');
        }
        const icon = applicationBrandingUI.createIcon(png);
        document.body.append(icon);
        await waitFor(() => icon.querySelector('img').complete);
        check(icon.querySelector('img').naturalWidth === 1, 'Valid list icon did not load');
        icon.querySelector('img').src = 'data:image/png;base64,AAAA';
        await waitFor(() => icon.querySelector('img').hidden);
        check(!icon.querySelector('i').hidden, 'Failed icon has no fallback');
        const logo = document.getElementById('loginLogo');
        applicationBrandingUI.setLogo(logo, png);
        await waitFor(() => !logo.hidden);
        applicationBrandingUI.setLogo(logo, null);
        check(logo.hidden && !logo.hasAttribute('src'), 'Null login logo is visible');
        check(window.errors.length === 0, window.errors.join('; '));
        document.getElementById('result').textContent = 'PASS';
    })().catch(error => { document.getElementById('result').textContent = 'FAIL: ' + error.message; });
    </script></body></html>'''
    with tempfile.TemporaryDirectory(prefix="ufastauthd3-branding-") as temp:
        fixture = Path(temp) / "fixture.html"
        fixture.write_text(html)
        result = subprocess.run([
            args.chrome, "--headless", "--no-sandbox", "--disable-gpu", "--allow-file-access-from-files",
            "--user-data-dir=" + str(Path(temp) / "profile"), "--virtual-time-budget=5000",
            "--dump-dom", fixture.as_uri(),
        ], capture_output=True, text=True, timeout=30, check=True)
        if '<pre id="result">PASS</pre>' not in result.stdout:
            status = re.search(r'<pre id="result">(.*?)</pre>', result.stdout, re.S)
            raise RuntimeError(status.group(1) if status else "No browser test result")
    print("Browser branding tests passed: upload, preview, removal, stale requests and safe rendering")


if __name__ == "__main__":
    main()
