"""Verify portal composition and escaping with the installed MantidsLang renderer."""

import argparse
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess

WEB = Path(__file__).resolve().parents[1] / 'var/www/ufastauthd3'
RENDER = re.compile(r'\{\{#render\[([^\]]+)\]!\}\}')


class VersionText(HTMLParser):
    """Collect the visible version without depending on the renderer's entity spelling."""

    def __init__(self):
        """Initialize the version capture state."""
        super().__init__(convert_charrefs=True)
        self.capturing = False
        self.text = ''

    def handle_starttag(self, tag, attrs):
        """Start capturing the version element's text."""
        if dict(attrs).get('id') == 'version':
            self.capturing = True

    def handle_endtag(self, tag):
        """Stop capturing at the closing span."""
        if tag == 'span':
            self.capturing = False

    def handle_data(self, data):
        """Record decoded text within the version element."""
        if self.capturing:
            self.text += data


def check_templates(renderer):
    """Render every entry page and reject missing fragments or unsafe HTML output."""
    hostile = '</span><script>window.templateXSS=true</script>&"\''
    count = 0
    for name in ('admin', 'user', 'login'):
        portal = WEB / 'portals' / name
        for path in portal.rglob('*.html'):
            source = path.read_text()
            assert '<%' not in source, f'Legacy directive in {path}'
            for target in RENDER.findall(source):
                fragment = portal / target.lstrip('/')
                assert fragment.is_file(), f'Missing include {target}'
                assert not RENDER.search(fragment.read_text()), f'Nested render in {target}'
            if path.parent != portal:
                continue
            for active in (False, True):
                rendered = subprocess.run([renderer, str(portal), str(path)], input=json.dumps({
                    'software': {'version': hostile},
                    'session': {'isActive': active, **({'user': hostile} if active else {})}
                }), capture_output=True, text=True, check=True).stdout
                assert '{{#' not in rendered and '<%' not in rendered, f'Unprocessed template {path}'
                assert hostile not in rendered, f'Unescaped version in {path}'
                version = VersionText()
                version.feed(rendered)
                assert version.text == hostile, f'Missing or damaged version in {path}'
                if name != 'login':
                    assert 'id="main-content"' in rendered and 'id="portalSidebar"' in rendered, path
                    assert 'id="apptitle"' in rendered and 'id="version"' in rendered, path
                if path.name == 'authentication-slots.html':
                    assert rendered.count('class="container-fluid pass-strength-form"') == 2
                    assert rendered.count('function buildStrengthJSON(') == 1
                if name == 'admin' and path.name == 'applications.html':
                    for element in ('modalEditApplication', 'applicationBranding', 'modalEditRole', 'modalEditActivity'):
                        assert f'id="{element}"' in rendered, f'Missing dialog {element}'
                count += 1
        rules = json.loads((portal / 'resources.conf').read_text())
        processing = [rule for rule in rules if any(a['type'] == 'PROCESS_AS' for a in rule['actions'])]
        assert len(processing) == 1
        assert all(a.get('mode') == 'MANTIDSLANG' for a in processing[0]['actions'] if a['type'] == 'PROCESS_AS')
        assert not any(re.search(regex, '/assets/js/main.js') for regex in processing[0]['uriRegexs'])
        assert processing[0].get('requireSession', False) == (name != 'login')
    # The auth helper intentionally retains server-rendered session data via HTMLI.
    rules = json.loads((WEB / 'authhandler/resources.conf').read_text())
    helper = next(rule for rule in rules if any(re.search(regex, '/assets/js/auth.js')
                                               for regex in rule['uriRegexs']))
    assert helper['actions'] == [{'type': 'PROCESS_AS', 'mode': 'HTMLIENGINE'}, {'type': 'ACCEPT'}]
    assert not helper.get('requireSession', False), 'Renewal pages must also load the helper'
    print(f'PASS: {count} native template renders, flat includes, escaping and processing rules')


def main():
    """Run the native template regression against a supplied renderer executable."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--renderer', required=True)
    args = parser.parse_args()
    check_templates(args.renderer)


if __name__ == '__main__':
    main()
