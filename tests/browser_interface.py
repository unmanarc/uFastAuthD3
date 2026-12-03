"""Check real portal templates and interactions in Chrome with isolated API fixtures.

Usage: python3 tests/browser_interface.py [--screenshots /tmp/portal-previews]
Requires Python Playwright, Google Chrome, and `npm run build-assets` in var/www.
No application server or live account is required; every HTTP request is intercepted.
"""

import argparse
import json
import mimetypes
from pathlib import Path
import re
import shutil
import subprocess
import os
import time
from urllib.parse import unquote, urlparse

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "var/www/ufastauthd3"
INCLUDE = re.compile(r"\{\{#render\[([^\]]+)\]!\}\}")


def expand_template(path, portal):
    """Render through MantidsLang when configured, or expand the flat fixture layout."""
    renderer = os.environ.get('UFASTAUTHD3_TEMPLATE_RENDERER')
    if renderer:
        return subprocess.run([renderer, str(portal), str(path)], input=json.dumps({
            'software': {'version': '3.0'}, 'session': {'isActive': True, 'user': 'account-0'}
        }), text=True, capture_output=True, check=True).stdout
    # This fallback supports only the portal's flat includes and version output.
    source = INCLUDE.sub(lambda match: (portal / match[1].lstrip('/')).read_text(), path.read_text())
    return source.replace('{{#print_htmlescaped[$software.version]!}}', '3.0')


def admin_log_response(endpoint, arguments):
    """Model global log paging and literal filters using hostile stored event text."""
    current = endpoint == 'searchLoggedInUsers'
    audit = endpoint == 'searchSecurityAudit'
    authentication = endpoint == 'searchAuthenticationEvents'
    states = (['UPDATE', 'CREATE'] if audit else ['success', 'failed', 'change_required', 'expired_credential']
              if authentication else ['active', 'idle', 'closed', 'expired'])
    rows = [{'eventId': str(index), 'occurredAt': '2026-11-28 12:00:00',
             'accountUUID': f'account-{index % 3}', 'displayName': ['Alex Morgan', 'Jordan Lee', 'Sam Rivera'][index % 3],
             'appName': '' if authentication else ['Workspace', 'Analytics'][index % 2],
             'ip': '2001:db8::10', 'userAgent': '<img src=x onerror=window.logXSS=true> log_%',
             'tlsCN': '', 'status': states[index % len(states)],
             'category': ['accounts', 'roles'][index % 2] if audit else 'authentication' if authentication else 'sessions',
             'description': 'Changed permissions' if audit else 'Authenticated' if authentication else '',
             'actor': 'actor-uuid' if audit else '', 'target': '1',
             'accessExpiresAt': '2026-11-29 12:00:00', 'refreshExpiresAt': '2026-11-30 12:00:00',
             'endedAt': '' if index % 4 < 2 else '2026-11-28 13:00:00',
             'code': '1' if audit else '0' if authentication else '' if index % 4 < 2 else '4'}
            for index in range(56)]
    if current:
        rows = [row for row in rows if row['status'] in ('active', 'idle')]
    total = len(rows)
    status = arguments.get('status', 'all')
    allowed = {'open': ('active', 'idle'), 'ended': ('closed', 'expired')}.get(status, (status,))
    query = arguments.get('search', '').lower()
    rows = [row for row in rows if (status == 'all' or row['status'] in allowed)
            and all(not arguments.get(key) or arguments[key] == 'all' or row[key] == arguments[key]
                    for key in ('accountUUID', 'appName', 'ip', 'category'))
            and query in ' '.join(str(row[key]) for key in ('accountUUID', 'appName', 'ip', 'userAgent', 'actor', 'target', 'description')).lower()]
    rows.sort(key=lambda row: row.get(arguments.get('sort', 'occurredAt'), ''),
              reverse=arguments.get('direction', 'desc') == 'desc')
    start, length = arguments.get('start', 0), arguments.get('length', 25)
    return {'data': rows[start:start + length], 'recordsTotal': total, 'recordsFiltered': len(rows),
            'accountsCount': len({row['accountUUID'] for row in rows}), 'generatedAt': int(time.time()),
            'start': start, 'length': length}


def global_settings_response():
    """Provide editable settings with real types and restart metadata."""
    definitions = [
        ('LoginPortal.Registration.AllowSelfRegistration', 'Allow user registration', 'Registration', False, 0, 0),
        ('LoginPortal.Registration.AutoConfirm', 'Automatically confirm registered accounts', 'Registration', False, 0, 0),
        ('LoginPortal.Registration.AttemptDelaySeconds', 'Registration attempt delay (seconds)', 'Registration', 10, 1, 60),
        ('LoginPortal.Registration.SessionTimeoutSeconds', 'Registration session lifetime (seconds)', 'Registration', 300, 120, 900),
        ('UserInfo.DisplayFormat', 'User display format', 'User information', '{{USERNAME}}', 0, 0),
        ('ResourceMonitor.Enabled', 'Enable resource monitoring', 'Resource monitor', True, 0, 0),
        ('ResourceMonitor.SamplesPerSeries', 'Samples per resolution', 'Resource monitor', 300, 1, 3000),
        ('ResourceMonitor.FastIntervalSeconds', 'Fast sampling interval (seconds)', 'Resource monitor', 3, 1, 60),
        ('ResourceMonitor.MinuteIntervalSeconds', 'Medium sampling interval (seconds)', 'Resource monitor', 60, 1, 3600),
        ('ResourceMonitor.HourIntervalSeconds', 'Long sampling interval (seconds)', 'Resource monitor', 3600, 1, 86400),
        ('LoginPortal.AuthenticationTimeout', 'Authentication timeout (seconds)', 'Authentication', 300, 30, 3600)]
    return {'revision': 0, 'restartRequired': False, 'restartAvailable': True, 'restartPending': False,
            'settings': [{'key': key, 'label': label, 'group': group, 'value': value, 'activeValue': value,
                          'type': 'boolean' if isinstance(value, bool) else 'integer' if isinstance(value, int) else 'string',
                          'minimum': minimum, 'maximum': maximum, 'requiresRestart': True}
                         for key, label, group, value, minimum, maximum in definitions]}


def api_response(endpoint, arguments):
    """Return representative read-only data without depending on a running daemon."""
    if endpoint == 'getGlobalSettings':
        return global_settings_response()
    if endpoint == 'listAccountDetailFieldGroups':
        return [{'groupName': 'Personal Information', 'orderPriority': 0}, {'groupName': 'Contact Details', 'orderPriority': 1}]
    if endpoint in ('searchLoggedInUsers', 'searchLoginHistory', 'searchAuthenticationEvents', 'searchSecurityAudit'):
        return admin_log_response(endpoint, arguments)
    if endpoint == 'getResourceHistory':
        resolution = arguments.get('resolution', '3s')
        interval = {'3s': 3, '1m': 60, '60m': 3600}[resolution]
        now = int(time.time() * 1000)
        samples = [{'timestamp': now - (3 - index) * interval * 1000, 'processId': 1234,
                    'processUptimeSeconds': 300, 'systemUptimeSeconds': 86400,
                    'processCpuPercent': value, 'systemCpuPercent': 24,
                    'residentMemoryBytes': None if value is None else 33554432,
                    'peakResidentMemoryBytes': 41943040, 'virtualMemoryBytes': 134217728,
                    'logicalProcessorCount': 8, 'threadCount': 12, 'handleCount': 34,
                    'systemMemory': {'totalBytes': 8589934592, 'usedPercent': 42},
                    'processIO': {'readBytesPerSecond': 2048, 'writeBytesPerSecond': 1024,
                                  'storageReadBytesPerSecond': None, 'storageWriteBytesPerSecond': 0}}
                   for index, value in enumerate([0, None, 6, 9])]
        return {'component': 'uFastAuthD3', 'resolution': resolution, 'intervalSeconds': interval,
                'capacity': 300, 'running': True, 'latest': samples[-1], 'samples': samples}
    if endpoint == 'getDashboard':
        return {
            'generatedAt': 1795973400,
            'accounts': {'total': 1284, 'newLast7Days': 32, 'administrators': 8, 'disabled': 14,
                         'blocked': 3, 'unconfirmed': 19, 'expired': 6, 'neverSignedIn': 42},
            'sessions': {'onlineAccounts': 73, 'active': 109, 'idle': 22},
            'credentials': {'total': 2170, 'expired': 12, 'expiringSoon': 28, 'locked': 3, 'mustChange': 7},
            'configuration': {'applications': 12, 'schemes': 4, 'slots': 5, 'plaintextSlots': 0,
                              'unsaltedSlots': 1, 'skippableExpiredSlots': 0, 'schemesWithoutRequiredSlots': 0,
                              'schemesWithoutRequiredTotp': 2, 'missingDefaultScheme': 0,
                              'applicationsMissingKeys': 1, 'applicationsWithHttpUrls': 2,
                              'accountsWithoutCredentials': 4, 'administratorsWithoutTotp': 2},
            'activity': {'signInsLast24Hours': 326, 'failedChecksLast24Hours': 17},
            'daily': [{'date': 1795392000 + index * 86400, 'signIns': sign_ins, 'failedChecks': failures}
                      for index, (sign_ins, failures) in enumerate([(180, 8), (245, 12), (212, 5), (310, 23),
                                                                   (288, 11), (354, 9), (326, 17)])]
        }
    if endpoint == 'getUserPublicData':
        return {'displayName': 'Alex Morgan', 'logins': ['alex'], 'maxAge': 3600}
    if endpoint == 'getApplicationPublicData':
        return {'loginMode': 'EMBEDDED', 'session': {'enableInactivityTimeout': False}}
    if endpoint == 'getApplicationLoginPublicData':
        return {'mode': 'DOMAIN', 'loginIdentifierPatterns': ['^[a-zA-Z0-9_]+$'], 'app': {'name': arguments.get('app') or 'Workspace',
                'description': 'Workspace', 'branding': {},
                'session': {'useSessionCookiesByDefault': True}}}
    if endpoint == 'refreshAccessToken':
        return {'maxAge': 3600}
    accounts = [
        {"accountUUID": f"account-{i}", "displayName": name, "creation": 1793404800,
         "expiration": 0, "lastLogin": 1795946700, "lastPasswordChange": 1793404800,
         "applications": [{"name": "Workspace", "isAppAdmin": i == 0}],
         "DT_RowData": {"isEnabled": True, "isAccountConfirmed": True, "isBlocked": False,
                        "isInactive": False, "hasBlockedCredential": False, "isAdmin": i == 0}}
        for i, name in enumerate(["Alex Morgan", "Jordan Lee", "Sam Rivera"])
    ]
    apps = [
        {"appName": name, "appDescription": description, "registeredAccounts": count,
         "DT_RowData": {"appCreatorDisplayName": "Alex Morgan", "appCreatorAccountUUID": "account-0"}}
        for name, description, count in [("Workspace", "Your team's shared workspace", 24),
                                         ("Analytics", "Reports and operational insights", 12),
                                         ("Support", "Customer support and service tools", 8)]
    ]
    field_definitions = {
        # Match the built-in USERNAME field: visibility is intentionally absent.
        'USERNAME': {"description": "Login Username", "fieldType": "TEXTLINE",
                     "isOptionalField": False, "isUnique": True, "isLoginIdentifier": True,
                     "extendedAttributes": {"security": {"canUserEdit": True, "canUserView": True},
                                            "behavior": {"regexpValidator": "^[a-zA-Z0-9_]+$"}}},
        'EXTERNAL_ID': {"description": "External identifier", "fieldType": "TEXTLINE",
                        "isOptionalField": True, "isUnique": True, "isLoginIdentifier": False,
                        "extendedAttributes": None},
        'NICKNAME': {"description": "Nickname", "fieldType": "TEXTLINE", "isOptionalField": True,
                     "isUnique": False, "isLoginIdentifier": False,
                     "extendedAttributes": {"visibility": {"includeInToken": True, "includeInAPISync": False},
                                            "security": {"canUserEdit": False, "canUserView": True},
                                            "behavior": {"regexpValidator": ""}}},
        'CONTACT_EMAIL': {"description": "Contact email", "fieldType": "EMAIL", "isOptionalField": True,
                          "isUnique": False, "isLoginIdentifier": False,
                          "extendedAttributes": {"visibility": {"includeInToken": True, "includeInAPISync": True,
                                                                 "includeInSearch": True, "includeInColumnView": True},
                                                 "security": {"canUserEdit": True, "canUserView": True}}}
    }
    for index, (name, definition) in enumerate(field_definitions.items()):
        definition['groupName'] = 'Contact Details' if name == 'CONTACT_EMAIL' else 'Personal Information'
        definition['orderPriority'] = index
    if endpoint == 'getAccountDetailField':
        return field_definitions[arguments['fieldName']]
    if endpoint == 'doesApplicationExist':
        return True
    if endpoint == 'getApplicationInfo':
        configured = arguments['appName'] == 'Workspace'
        return {"branding": {}, "details": {"description": arguments['appName'] + ' description'},
                "applicationAttributes": {"canAdminModifyApplicationSecurityContext": True,
                                          "canUserAutoRegister": configured, "appSyncEnabled": configured,
                                          "useEmbeddedInPortalAuthentication": False},
                "accounts": [], "activities": [],
                "loginFlow": {"callbackURI": "https://workspace.test/auth", "loginOrigins": [],
                              "redirectURIs": [], "defaultRedirectURI": ""},
                "tokenConfig": {"sessionConfiguration": None, "tokensConfiguration": {
                    "signAlgorithm": "HS256", "includeApplicationScopes": False,
                    "includeApplicationRoles": False, "includeBasicAccountInfo": False,
                    "allowRefreshTokenRenovation": True,
                    "accessToken": {"useSessionCookiesByDefault": False, "path": "/saved-access", "timeout": 900},
                    "refreshToken": {"path": "/saved-refresh", "timeout": 3600}}
                    if configured else None}}
    if endpoint == 'getAccountFlags':
        return {"enabled": True, "confirmed": False, "admin": True, "blocked": False}
    if endpoint == 'searchAccountSessions':
        rows = [{"f_appName": app, "loginDateTime": "2026-11-28 12:00:00", "loginIP": "192.0.2.1",
                 "icon": {'Workspace': 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL1sAAAAASUVORK5CYII=',
                          'Analytics': None, 'Support': 'data:image/png;base64,YmFk'}[app],
                 "loginUserAgent": {'Workspace': 'Mozilla/5.0 Firefox/132.0',
                                    'Analytics': 'Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0',
                                    'Support': 'Mozilla/5.0 Version/18.1 Safari/605.1.15'}[app],
                 "logoutDateTime": 1795867500 if status in ('closed', 'expired') else None,
                 "logoutReason": reason, "sessionStatus": status, "isActive": status == 'active',
                 "accessTokenExpiration": 1795867600, "refreshTokenExpiration": 1795870000}
                for app, status, reason in [('Workspace', 'active', 0), ('Analytics', 'active', 0),
                                           ('Support', 'idle', 0), ('Workspace', 'closed', 3),
                                           ('Support', 'closed', 4), ('Analytics', 'expired', 2)]]
        status = arguments.get('sessionStatus', 'all')
        states = {'open': ('active', 'idle'), 'closed': ('closed', 'expired')}.get(status, (status,))
        query = arguments.get('search', {}).get('value', '').lower()
        matches = [row for row in rows if (status == 'all' or row['sessionStatus'] in states)
                   and query in (row['f_appName'] + row['loginIP']).lower()]
        start = arguments.get('start', 0)
        length = arguments.get('length', 10)
        return {"draw": arguments.get('draw', 1), "recordsTotal": len(rows),
                "recordsFiltered": len(matches), "data": matches[start:start + length]}
    if endpoint.startswith('search'):
        fields = [{"fieldName": name, "fieldDescription": field['description'], **field}
                  for name, field in field_definitions.items()]
        rows = {"searchAccounts": accounts, "searchApplications": apps, "searchFields": fields}.get(endpoint, [])
        query = arguments.get('search', {}).get('value', '').lower()
        matches = [row for row in rows if query in json.dumps(row).lower()]
        start = arguments.get('start', 0)
        length = arguments.get('length', 10)
        return {"draw": arguments.get('draw', 1), "recordsTotal": len(rows),
                "recordsFiltered": len(matches), "data": matches[start:start + length]}
    if endpoint == 'listAuthenticationSchemes':
        return {"schemes": [{"id": 1, "description": "Password and authenticator"}], "defaultSchemeId": 1}
    if endpoint == 'listAuthenticationSlots':
        return [{"id": 1, "description": "Account password", "passwordFunction": 2,
                 "canSkipWhenExpired": True, "defaultExpirationSeconds": 600,
                 "totp2FAStepsToleranceWindow": 0, "strengthJSONValidator": {
                     "enabled": True, "requireUppercase": False, "minLength": 24,
                     "minUniqueChars": 0, "disallowCommonPasswords": False}},
                {"id": 2, "description": "Authenticator code", "passwordFunction": 5,
                 "canSkipWhenExpired": False, "strengthJSONValidator": None},
                {"id": 3, "description": "Password without policy", "passwordFunction": 2}]
    if endpoint == 'getDashboardData':
        return {"lastLogin": {"timestamp": 1795946700, "loginIP": "2001:db8::10",
                              "loginUserAgent": "Mozilla/5.0 Firefox/132.0"}, "activeSessionsCount": 2,
                "activePasswordSlots": {"used": 2, "total": 3}, "applicationsCount": 3}
    if endpoint == 'getProfileImage':
        return {'image': None}
    if endpoint == 'getAccountDetailFieldsValues':
        return [{"name": name, "description": description, "type": field_type, "value": value, "groupName": "Personal Information", "groupOrderPriority": 0, "extendedAttribs": {"security": {"canUserEdit": True}}}
                for name, description, field_type, value in [
                    ('name', 'Display name', 'TEXTLINE', 'Alex Morgan'),
                    ('email', 'Email address', 'EMAIL', 'alex@example.test'),
                    ('notifications', 'Email notifications', 'CHECKBOX', 'true'),
                    ('optionalNotifications', 'Optional notifications', 'CHECKBOX', 'false')]] + [
                        {"name": "managedPreference", "description": "Managed preference",
                         "type": "CHECKBOX", "value": 'true', "groupName": "Personal Information", "groupOrderPriority": 0,
                         "extendedAttribs": {"security": {"canUserEdit": False}}}]
    if endpoint == 'listAccountApplicationsFullInfo':
        return [{"name": "Workspace", "description": "Your team's shared workspace", "isAppAdmin": True,
                 "roles": ['Administrator'], "allScopes": ['read', 'write'], "enrollmentDate": 1793404800}]
    if endpoint == 'listAllAuthCredentialSlotsPublicData':
        return [{"slotId": 1, "isActive": True, "credential": {"slotDetails": {
            "description": "Account password", "passwordFunction": 2}, "expirationTimestamp": 0,
            "lastChange": 1793404800, "badAttempts": 0}}]
    if endpoint == 'preAuthorize':
        return {"defaultScheme": 0, "availableSchemes": [{"description": "Password", "firstSlot": {
            "details": {"description": "Account password", "passwordFunction": 2}}}]}
    return []


def install_routes(context, portal_name):
    """Serve actual local assets and expanded pages through an isolated browser route."""
    portal = WEB / 'portals' / portal_name
    state = {"errors": [], "searches": [], "fail_next": set(), "writes": [], "reads": [], "responses": {}}

    def handle(route):
        """Resolve one synthetic HTTP request without external network access."""
        url = urlparse(route.request.url)
        path = unquote(url.path).lstrip('/')
        if path.startswith(('api/', 'auth/api/')):
            endpoint = path.rsplit('/', 1)[-1]
            if route.request.method == 'GET':
                state['reads'].append(endpoint)
            if route.request.method != 'GET':
                state['writes'].append({"endpoint": endpoint, "data": route.request.post_data_json})
            try:
                arguments = json.loads(unquote(url.query)) if url.query else {}
            except json.JSONDecodeError:
                arguments = {}
            if endpoint.startswith('search'):
                state['searches'].append(arguments)
            if endpoint in state['fail_next']:
                state['fail_next'].remove(endpoint)
                route.fulfill(status=503, json={"message": "Temporary test failure"})
            elif endpoint == 'authorize':
                route.fulfill(status=401, json={"message": "Check your password and try again."})
            else:
                route.fulfill(json=state['responses'].get(endpoint, api_response(endpoint, arguments)))
            return
        if path.startswith('local/'):
            file = WEB / 'global' / path
        elif path.startswith('auth/assets/'):
            file = WEB / 'authhandler' / path.removeprefix('auth/')
        elif path.startswith('assets/'):
            local_asset = portal / path
            file = local_asset if local_asset.is_file() else WEB / 'global' / path
        else:
            file = portal / (path if path.endswith('.html') else (path or 'index') + '.html')
        if not file.is_file():
            state['errors'].append(f'Missing resource: {path}')
            route.fulfill(status=404, body='Not found')
            return
        if path == 'auth/assets/js/auth.js':
            # Model HTMLI's server-side API envelopes before executing the helper.
            source = file.read_text()
            values = {'ufad3_maxAge': 3600, 'ufad3_accountUUID': 'account-0'}
            for name, endpoint in (('ufad3_applicationPublicData', 'getApplicationPublicData'),
                                   ('ufad3_accountPublicData', 'getUserPublicData')):
                values[name] = {'httpResponseCode': 200,
                                'body': state['responses'].get(endpoint, api_response(endpoint, {}))}
            source = re.sub(r'//<%j(?:var|func)/([^:]+):.*?%>//',
                            lambda match: 'const ' + match[1] + ' = ' + json.dumps(values[match[1]]) + ';', source)
            route.fulfill(content_type='application/javascript', body=source)
        elif file.suffix == '.html':
            route.fulfill(content_type='text/html', body=expand_template(file, portal))
        else:
            route.fulfill(content_type=mimetypes.guess_type(file)[0] or 'application/octet-stream', body=file.read_bytes())

    context.route('**/*', handle)
    if portal_name != 'login':
        context.add_cookies([{'name': 'SessionPublicData', 'value': 'fixture', 'url': 'http://portal.test'}])
    return state


def assert_fits(page, name):
    """Fail when a page leaks horizontal overflow outside its local table scrollers."""
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1'), f'{name}: horizontal page overflow'


def check_account_field_directory(page):
    """Keep properties complete, omit inactive flags, and decorate only the type column."""
    expected = {
        'USERNAME': {'Required', 'Unique', 'Login identifier', 'User editable', 'User visible', 'Format validation'},
        'EXTERNAL_ID': {'Optional', 'Unique'},
        'NICKNAME': {'Optional', 'Included in token', 'User visible'},
        'CONTACT_EMAIL': {'Optional', 'Included in token', 'Included in API sync', 'Included in search',
                          'Included in column view', 'User editable', 'User visible'}
    }
    for name, properties in expected.items():
        row = page.locator('.account-fields-table tbody tr').filter(has_text=name)
        cells = row.locator('td')
        assert cells.nth(0).inner_text() == name
        assert cells.nth(0).locator('i').count() == 0, 'Type icon remained in Field Name'
        assert cells.nth(2).locator('i').count() == 1, 'Field Type has no icon'
        assert set(cells.nth(3).locator('.badge').all_text_contents()) == properties, f'{name}: incomplete properties'
    email_type = page.locator('.account-fields-table tbody tr').filter(has_text='CONTACT_EMAIL').locator('td').nth(2)
    assert email_type.inner_text() == 'Email'
    assert email_type.locator('.fa-envelope').count() == 1


def check_account_field_editor(page, state):
    """Load real edit actions, including built-in fields with absent optional attributes."""
    page.goto('http://portal.test/account-fields')
    page.wait_for_load_state('networkidle')
    modal = page.locator('#modalCreateAccountField')
    for name, unique, login_identifier in [('USERNAME', True, True), ('EXTERNAL_ID', True, False), ('NICKNAME', False, False)]:
        row = page.locator('.account-fields-table tbody tr').filter(has_text=name)
        row.get_by_role('button', name=re.compile('^Edit:')).click()
        page.wait_for_function('(name) => document.querySelector("#fieldName").value === name', arg=name)
        assert modal.locator('#isUnique').is_checked() == unique, f'{name}: saved Unique state was not loaded'
        assert modal.locator('#isLoginIdentifier').is_checked() == login_identifier
        assert modal.locator('#isUnique').is_disabled() == login_identifier
        assert modal.locator('#canUserView').is_checked() == (name != 'EXTERNAL_ID')
        assert modal.locator('#includeInToken').is_checked() == (name == 'NICKNAME')
        assert modal.locator('#includeInAPISync').is_checked() is False
        if name == 'NICKNAME':
            # Changing a login identifier must still enforce uniqueness after styling.
            modal.locator('#isLoginIdentifier').check()
            assert modal.locator('#isUnique').is_checked()
            assert modal.locator('#isUnique').is_disabled()
        # Saving another setting must preserve Optional, which has no rendered control.
        page.evaluate('ajaxCreateAccountField(true)')
        page.wait_for_function('!document.querySelector("#modalCreateAccountField").classList.contains("show")')
        saved = next(write for write in reversed(state['writes']) if write['endpoint'] == 'updateAccountDetailField')
        assert saved['data']['isOptionalField'] == (name != 'USERNAME'), 'Editing changed the stored Optional flag'
        assert saved['data']['isUnique'] == (unique or name == 'NICKNAME')
    page.get_by_role('button', name='Create field', exact=True).first.click()
    assert not modal.locator('#isUnique').is_checked(), 'Create retained the previously edited Unique state'
    assert not modal.locator('#isUnique').is_disabled()
    modal.locator('.btn-close').click()
    page.wait_for_function('!document.querySelector("#modalCreateAccountField").classList.contains("show")')


def check_application_state(page):
    """Load different applications through the real edit action and verify optional groups."""
    page.goto('http://portal.test/applications')
    page.wait_for_load_state('networkidle')
    modal = page.locator('#modalEditApplication')
    for name, configured in [('Workspace', True), ('Analytics', False)]:
        page.locator('#applicationsTable tbody tr').filter(has_text=name).get_by_role('button', name=re.compile('^Edit:')).click()
        page.wait_for_function('(name) => document.querySelector("#description").value === name + " description"', arg=name)
        assert modal.locator('#description').input_value() == name + ' description', 'Token loading interrupted application details'
        assert modal.locator('#canUserAutoRegister').is_checked() == configured
        assert modal.locator('#allowRefreshTokenRenovation').is_checked() == configured
        assert modal.locator('#includeApplicationScopes').is_checked() != configured
        assert modal.locator('#useSessionCookiesByDefault').is_checked() != configured
        assert modal.locator('#accessTokenPath').input_value() == ('/saved-access' if configured else '/')
        assert modal.locator('#refreshTokenPath').input_value() == ('/saved-refresh' if configured else '/auth')
        assert modal.locator('#accessTokenTimeout').input_value() == ('900' if configured else '300')
        assert not modal.locator('#enableInactivityTimeout').is_checked()
        modal.locator('.btn-close').click()
        page.wait_for_function('!document.querySelector("#modalEditApplication").classList.contains("show")')
    # Minimal token options must use the default algorithm without throwing.
    page.evaluate('populateApplicationTokensConfig({tokensConfiguration: {}, sessionConfiguration: {inactivityGraceTime: 0}})')
    assert page.locator('#signAlgorithm').input_value() == 'HS256'
    assert page.locator('#sessionInactivityGraceTime').input_value() == '0'
    page.evaluate("document.querySelector('#useSessionCookiesByDefault').checked = false; discardApplicationTokenConfig()")
    assert page.locator('#useSessionCookiesByDefault').is_checked()


def check_slot_state(page):
    """Switch between populated, null and absent password policies without stale controls."""
    page.goto('http://portal.test/authentication-slots')
    page.wait_for_load_state('networkidle')
    for slot_id in (1, 2, 3):
        page.evaluate('(id) => editAuthSlot(id)', slot_id)
        policy = page.locator('#editStrengthForm')
        assert page.locator('#editCanSkipWhenExpired').is_checked() == (slot_id == 1)
        assert policy.locator('[data-field="strengthEnabled"]').is_checked() == (slot_id == 1)
        assert policy.locator('[data-field="strengthRequireUppercase"]').is_checked() == (slot_id != 1)
        assert policy.locator('[data-field="strengthMinLength"]').input_value() == ('24' if slot_id == 1 else '8')
        if slot_id == 1:
            assert policy.locator('[data-field="strengthMinUnique"]').input_value() == '0'
        else:
            assert policy.locator('[data-field]:not([data-field="strengthEnabled"])').evaluate_all('fields => fields.every(field => field.disabled)')


def check_account_state(page, state):
    """Keep account details and the separate privileges tab independently editable and saved."""
    page.goto('http://portal.test/accounts')
    page.wait_for_load_state('networkidle')
    page.evaluate("""loadAndEditAccount(btoa('account-0'));
        bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditAccount')).show();""")
    modal = page.locator('#modalEditAccount')
    notifications = modal.locator('[id="' + 'notifications'.encode().hex() + '"]')
    notifications.wait_for()
    page.wait_for_function('!document.querySelector("#accountPrivilegeFields").disabled')
    assert notifications.is_checked()
    assert not modal.locator('[id="' + 'optionalNotifications'.encode().hex() + '"]').is_checked()
    assert modal.locator('#isEnabledEdit').is_checked()
    assert modal.locator('#isAdminEdit').is_checked()
    assert not modal.locator('#isConfirmedEdit').is_checked()
    assert modal.locator('#isEnabledEdit').is_hidden(), 'Privileges remained visible in Details'
    notifications.uncheck()
    before = len(state['writes'])
    modal.get_by_role('button', name='Update Account Details', exact=True).click()
    page.wait_for_function('getComputedStyle(document.querySelector("#modifyButtons")).display === "none"')
    saved = next(write for write in reversed(state['writes']) if write['endpoint'] == 'updateAccountDetailFieldsValues')
    values = {field['name']: field.get('value') for field in saved['data']['fieldValues']}
    assert values['notifications'] == 'false' and values['optionalNotifications'] == 'false'
    assert all(write['endpoint'] != 'changeAccountFlags' for write in state['writes'][before:]), 'Details save also wrote privileges'

    # Preserve an unsaved profile edit while saving or discarding privileges in the other tab.
    notifications.uncheck()
    modal.get_by_role('tab', name='Account Privileges', exact=True).click()
    privileges = modal.locator('#account-privileges')
    assert privileges.is_visible() and modal.locator('#details').is_hidden()
    assert privileges.locator('#isEnabledEdit').is_visible()
    privileges.locator('#isConfirmedEdit').check()
    before = len(state['writes'])
    privileges.get_by_role('button', name='Update Account Privileges', exact=True).click()
    page.wait_for_function('getComputedStyle(document.querySelector("#modifyPrivilegeButtons")).display === "none"')
    flags = next(write for write in reversed(state['writes']) if write['endpoint'] == 'changeAccountFlags')['data']['flags']
    assert flags == {"enabled": True, "confirmed": True, "admin": True, "blocked": False}
    assert all(write['endpoint'] != 'updateAccountDetailFieldsValues' for write in state['writes'][before:]), 'Privilege save also wrote Details'
    assert not notifications.is_checked(), 'Saving privileges discarded an unsaved field'
    page.wait_for_function('!document.querySelector("#accountPrivilegeFields").disabled')
    privileges.locator('#isBlockedEdit').check()
    privileges.get_by_role('button', name='Discard Changes', exact=True).click()
    page.wait_for_function('!document.querySelector("#accountPrivilegeFields").disabled')
    assert not privileges.locator('#isBlockedEdit').is_checked()
    modal.get_by_role('tab', name='Details', exact=True).click()
    assert modal.locator('#modifyButtons').is_visible(), 'Privilege discard cleared unsaved Details actions'
    assert not notifications.is_checked()
    modal.locator('.btn-close').click()
    page.wait_for_function('!document.querySelector("#modalEditAccount").classList.contains("show")')


def check_session_history(page, state):
    """Check server status rendering, filter requests, pagination resets and refresh persistence."""
    table = page.locator('#accountSessions tbody')
    selector = page.get_by_label('Session status', exact=True)
    assert selector.input_value() == 'open'
    assert page.locator('#dashboardActiveSessions').inner_text() == '2'
    assert page.locator('#dashboardLastLoginIP').inner_text() == 'IP: 2001:db8::10'
    assert page.locator('#dashboardLastLoginBrowser').inner_text() == 'Browser: Firefox 132.0'
    assert table.locator('tr').count() == 3
    assert table.locator('tr').first.locator('td').nth(4).inner_text() == '-'
    # Real icons must decode; absent and broken images retain the shared generic fallback.
    page.wait_for_function('''() => {
        const image = document.querySelector('#accountSessions tbody tr:first-child .application-icon img');
        return image && image.naturalWidth > 0;
    }''')
    assert table.locator('tr').first.locator('.application-icon img').is_visible()
    assert table.locator('tr').nth(1).locator('.application-icon img').count() == 0
    assert table.locator('tr').nth(1).locator('.application-icon i').is_visible()
    page.wait_for_function('document.querySelectorAll("#accountSessions tbody tr")[2].querySelector(".application-icon img").hidden')
    assert table.locator('tr').nth(2).locator('.application-icon i').is_visible()
    assert [row.locator('td').nth(3).inner_text() for row in table.locator('tr').all()] == [
        'Firefox 132.0', 'Edge 130.0.0.0', 'Safari 18.1']
    # Specific browser tokens must take precedence over compatibility tokens, including on iOS.
    for agent, expected in [('Mozilla/5.0 Chrome/130.0 Safari/537.36 OPR/115.0', 'Opera 115.0'),
                            ('Mozilla/5.0 CriOS/130.0 Mobile Safari/604.1', 'Chrome 130.0'),
                            ('Mozilla/5.0 FxiOS/132.0 Mobile Safari/605.1.15', 'Firefox 132.0'),
                            ('Mozilla/5.0 EdgiOS/130.0 Mobile Safari/605.1.15', 'Edge 130.0'),
                            ('Mozilla/5.0 SamsungBrowser/27.0 Chrome/125.0', 'Samsung Internet 27.0'),
                            ('<img src=x onerror=alert(1)>', 'Unknown browser'), ('', 'Unknown browser')]:
        assert page.evaluate('agent => getBrowserName(agent)', agent) == expected
    hostile = '<img src=x onerror=alert(1)> Firefox/132.0'
    assert page.evaluate('''agent => {
        const container = document.createElement('div');
        container.innerHTML = renderBrowser(agent, 'display');
        return !container.querySelector('img') && container.textContent === 'Firefox 132.0'
            && container.firstChild.title === agent;
    }''', hostile), 'Recorded User-Agent was interpreted as HTML'
    assert table.locator('tr').first.locator('td').nth(3).locator('span').get_attribute('title') == 'Mozilla/5.0 Firefox/132.0'
    for status, labels in [('active', ['Active', 'Active']), ('idle', ['Idle']),
                           ('closed', ['Closed: User logout', 'Closed: Revoked', 'Expired']),
                           ('expired', ['Expired']), ('all', ['Active', 'Active', 'Idle',
                                                            'Closed: User logout', 'Closed: Revoked', 'Expired'])]:
        with page.expect_response('**/api/v1/searchAccountSessions*'):
            selector.select_option(status)
        page.wait_for_function('''expected => Array.from(document.querySelectorAll(
            '#accountSessions tbody tr td:last-child')).map(cell => cell.textContent.trim()).join('|') === expected''',
                               arg='|'.join(labels))
        assert state['searches'][-1]['sessionStatus'] == status
    # Move to a later page, then verify that a narrower filter starts at the first page.
    page.evaluate("accountSessions.page.len(1).page(1).draw('page')")
    page.wait_for_function('accountSessions.page.info().page === 1 && accountSessions.rows().data().length === 1')
    with page.expect_response('**/api/v1/searchAccountSessions*'):
        selector.select_option('idle')
    page.wait_for_function('accountSessions.page.info().page === 0 && accountSessions.rows().data()[0].sessionStatus === "idle"')
    with page.expect_response('**/api/v1/searchAccountSessions*'):
        page.locator('#sessionActivitySection').get_by_role('button', name='Refresh', exact=True).click()
    assert selector.input_value() == 'idle'
    assert next(search for search in reversed(state['searches']) if 'sessionStatus' in search)['sessionStatus'] == 'idle'
    with page.expect_response('**/api/v1/searchAccountSessions*'):
        selector.select_option('open')
    with page.expect_response('**/api/v1/searchAccountSessions*'):
        page.evaluate('accountSessions.page.len(10).draw()')
    page.wait_for_function('accountSessions.rows().data().length === 3')


def check_application_directory(page):
    """Type into the real search control and verify encoded requests and rendered results."""
    search = page.locator('#applicationsTable_wrapper input[type="search"]')
    for query, expected in [('Analytics', 1), ('unmatched + % &', 0), ('', 3)]:
        with page.expect_response('**/api/v1/searchApplications*') as pending:
            search.fill(query)
        response = pending.value
        arguments = json.loads(unquote(urlparse(response.url).query))
        assert arguments['search']['value'] == query, 'Application search lost the typed query'
        assert arguments['start'] == 0, 'Application search did not reset pagination'
        page.wait_for_function('''expected => {
            const table = new DataTable.Api('#applicationsTable');
            return table.rows().count() === expected && table.page.info().recordsDisplay === expected;
        }''', arg=expected)
        if expected == 1:
            assert page.locator('#applicationsTable tbody').inner_text().startswith(' Analytics')
        elif expected == 0:
            assert 'No matching records' in page.locator('#applicationsTable tbody').inner_text()


def check_portal(browser, portal_name, screenshots):
    """Exercise both viewport layouts, navigation, table search, modals, and feedback."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
    state = install_routes(context, portal_name)
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.on('dialog', lambda dialog: (state['errors'].append(dialog.message), dialog.dismiss()))
    pages = ['index', 'performance', 'logged-in-users', 'login-history', 'authentication-events', 'security-audit', 'accounts', 'unconfirmed-accounts', 'applications', 'account-fields', 'authentication-schemes', 'authentication-slots', 'global-settings', 'settings'] if portal_name == 'admin' else ['dashboard', 'profile', 'applications', 'credentials']
    for name in pages:
        page.goto('http://portal.test/' + name)
        page.wait_for_load_state('networkidle')
        assert page.locator('h1').count() == 1, f'{name}: missing page heading'
        expected_active_links = 0 if portal_name == 'admin' and name == 'settings' else 1
        assert page.locator('#menux [aria-current="page"]').count() == expected_active_links, f'{name}: incorrect active navigation'
        if portal_name == 'admin':
            expected_section = ('Monitoring' if name in ('index', 'performance') else
                                'Administration' if name in ('accounts', 'unconfirmed-accounts', 'applications') else
                                'Logs' if name in ('logged-in-users', 'login-history', 'authentication-events', 'security-audit') else 'Settings')
            assert page.locator('.page-eyebrow').text_content().strip() == expected_section, f'{name}: incorrect navigation section'
            assert page.locator('[data-navigation-section="Monitoring"] a').all_text_contents() == ['Dashboard', 'Performance']
            assert page.locator('[data-navigation-section="Administration"] a').all_text_contents() == ['Accounts', 'Unconfirmed accounts', 'Applications']
            assert page.locator('[data-navigation-section]').evaluate_all('(groups) => groups.map(group => group.dataset.navigationSection)') == ['Monitoring', 'Administration', 'Logs', 'Settings']
            settings_links = page.locator('[data-navigation-section="Settings"] a')
            assert '/account-fields' in settings_links.evaluate_all('(links) => links.map(link => link.getAttribute("href"))')
            if name == 'account-fields':
                check_account_field_directory(page)
        assert page.locator('.table-error').count() == 0, f'{name}: table initialization failed'
        assert page.locator('input[type="checkbox"]').evaluate_all('''fields => fields.every(field =>
            field.classList.contains('form-check-input') && field.getAttribute('role') === 'switch' &&
            field.closest('.form-switch'))'''), f'{name}: inconsistent boolean controls'
        assert_fits(page, name)
        if portal_name == 'user' and name == 'dashboard':
            check_session_history(page, state)
        if portal_name == 'user' and name == 'profile':
            preference = page.get_by_role('switch', name='Email notifications', exact=True)
            assert preference.is_checked(), 'Dynamic switch lost its initial value'
            assert not page.get_by_role('switch', name='Optional notifications', exact=True).is_checked(), 'Stored false string was interpreted as true'
            preference.press('Space')
            assert not preference.is_checked(), 'Dynamic switch does not respond to the keyboard'
            assert page.locator('#modifyButtons').is_visible(), 'Switch change did not trigger the profile handler'
            assert page.get_by_role('switch', name='Managed preference', exact=True).is_disabled()
            page.get_by_role('button', name='Update Account Details', exact=True).click()
            page.wait_for_function('getComputedStyle(document.querySelector("#modifyButtons")).display === "none"')
            saved = next(write for write in reversed(state['writes']) if write['endpoint'] == 'updateAccountDetailFieldsValues')
            values = {field['name']: field.get('value') for field in saved['data']['fieldValues']}
            assert values['notifications'] == 'false' and values['optionalNotifications'] == 'false', 'Unchecked fields were not serialized as false'
            assert 'managedPreference' not in values, 'Read-only preference was submitted'
        if screenshots and name in ('accounts', 'account-fields', 'dashboard', 'settings'):
            page.screenshot(path=str(screenshots / f'{portal_name}-{name}-desktop.png'), full_page=True)
        if portal_name == 'admin' and name == 'applications':
            check_application_directory(page)
            # Inspect the long tab list without issuing editor API writes or populating data.
            page.evaluate("bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditApplication')).show()")
            tabs = page.locator('#modalEditApplication #myTab')
            for width in (1440, 1024, 390, 320):
                page.set_viewport_size({'width': width, 'height': 844})
                assert tabs.evaluate('''list => {
                    const bounds = list.getBoundingClientRect();
                    return list.scrollWidth <= list.clientWidth + 1 &&
                        Array.from(list.querySelectorAll('[role="tab"]')).every(tab => {
                            const rect = tab.getBoundingClientRect();
                            return rect.left >= bounds.left - 1 && rect.right <= bounds.right + 1;
                        });
                }'''), f'Application tabs overflow at {width}px'
            for tab in tabs.locator('[role="tab"]').all():
                tab.click()
                assert page.locator(tab.get_attribute('data-bs-target')).is_visible()
            page.set_viewport_size({'width': 1440, 'height': 1000})
            page.locator('#tokens-tab').click()
            if screenshots:
                page.screenshot(path=str(screenshots / 'admin-application-editor-desktop.png'))
            page.set_viewport_size({'width': 390, 'height': 844})
            assert_fits(page, 'Application editor')
            page.locator('#branding-tab').click()
            assert page.locator('#applicationBranding').is_visible()
            if screenshots:
                page.screenshot(path=str(screenshots / 'admin-application-editor-mobile.png'))
            page.locator('#modalEditApplication .btn-close').click()
            page.wait_for_function("!document.querySelector('#modalEditApplication').classList.contains('show')")
            page.set_viewport_size({'width': 1440, 'height': 1000})
        for width in (390, 320):
            page.set_viewport_size({'width': width, 'height': 844})
            assert_fits(page, f'{name} at {width}px')
        page.locator('.sidebar-toggle').click()
        assert page.locator('#portalSidebar').is_visible(), f'{name}: mobile menu does not open'
        page.locator('.sidebar-toggle').click()
        if screenshots and name in ('accounts', 'dashboard'):
            page.screenshot(path=str(screenshots / f'{portal_name}-{name}-mobile.png'), full_page=True)
        page.set_viewport_size({'width': 1440, 'height': 1000})

    if portal_name == 'admin':
        check_account_field_editor(page, state)
        check_application_state(page)
        check_slot_state(page)
        check_account_state(page, state)
        page.goto('http://portal.test/accounts')
        page.wait_for_load_state('networkidle')
        search = page.locator('#accountsTable_wrapper input[type="search"]')
        search.fill('unmatched')
        page.wait_for_function("document.querySelector('#accountsTable').textContent.includes('No matching records')")
        search.fill('')
        page.wait_for_function("document.querySelector('#accountsTable').textContent.includes('Alex Morgan')")
        assert page.locator('#accountsTable button[aria-label^="Edit:"]').count() == 3
        page.set_viewport_size({'width': 390, 'height': 844})
        region = page.locator('#accountsTable').locator('..')
        region.focus()
        page.keyboard.press('End')
        assert region.evaluate('(el) => el.scrollWidth > el.clientWidth'), 'Account table should scroll within its own region'
        page.get_by_role('button', name='Create account', exact=True).click()
        page.wait_for_function("document.querySelector('#modalCreateAccount').classList.contains('show')")
        assert_fits(page, 'Create account modal')
        enabled = page.get_by_role('switch', name='Enable Account', exact=True)
        assert enabled.is_checked()
        enabled.press('Space')
        assert not page.locator('#isEnabled').is_checked(), 'Switch lost the original account input'
        enabled.press('Space')
        assert enabled.is_checked()
        if screenshots:
            page.screenshot(path=str(screenshots / 'admin-create-account-mobile.png'), full_page=True)
        page.locator('#modalCreateAccount .btn-close').click()
        page.wait_for_function("!document.querySelector('#modalCreateAccount').classList.contains('show')")
        page.evaluate("showTextToastError('<img src=x onerror=alert(1)>')")
        toast = page.locator('.toast-error')
        assert toast.locator('.toast-body').inner_text() == '<img src=x onerror=alert(1)>'
        assert toast.locator('img').count() == 0
        toast.locator('.btn-close').click()
        page.wait_for_function("!document.querySelector('.toast-error')")
        page.evaluate("showYesNoHTMLDialog('Delete this test item?', () => {window.confirmed = true;})")
        page.get_by_role('button', name='Confirm', exact=True).click()
        page.wait_for_function('window.confirmed === true && !document.querySelector("#yesNoDialog")')
        state['fail_next'].add('searchAccounts')
        page.goto('http://portal.test/accounts')
        page.locator('.table-error').wait_for()
        page.locator('.table-error button').click()
        page.wait_for_function("document.querySelector('#accountsTable').textContent.includes('Alex Morgan')")
        assert page.locator('.table-error').count() == 0
    else:
        page.goto('http://portal.test/dashboard')
        page.wait_for_load_state('networkidle')
        page.get_by_role('button', name='Password activity', exact=True).click()
        assert page.locator('#passwordActivitySection').is_visible()
        assert page.locator('#btnPassword').get_attribute('aria-pressed') == 'true'
        page.get_by_role('button', name='Session activity', exact=True).click()
        assert page.locator('#sessionActivitySection').is_visible()
        page.goto('http://portal.test/applications')
        page.wait_for_load_state('networkidle')
        page.get_by_label('Search applications').fill('unmatched')
        assert page.locator('#applicationsEmpty').is_visible()
        page.get_by_label('Search applications').fill('workspace')
        page.get_by_role('button', name='View roles and permissions').click()
        assert page.locator('#modalAppName').inner_text() == 'Workspace'
        page.locator('#modalAppScopes .btn-close').click()
        state['fail_next'].add('listAllAuthCredentialSlotsPublicData')
        page.goto('http://portal.test/credentials')
        page.locator('#credentialsError').wait_for()
        assert not page.locator('#credentialsLoading').is_visible()
        page.locator('#credentialsError button').click()
        page.locator('#cred-card-0').wait_for()
        assert not page.locator('#credentialsError').is_visible()
    assert not state['errors'], '\n'.join(state['errors'])
    context.close()
    print(f'PASS: {portal_name} desktop/mobile layouts and interactions')


def check_login(browser, screenshots):
    """Check sign-in transitions, autofill labels, error announcements, and short screens."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
    state = install_routes(context, 'login')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    state['fail_next'].add('getApplicationLoginPublicData')
    page.goto('http://portal.test/?app=Workspace')
    page.locator('#retryLoginSettings').wait_for()
    assert page.locator('#usernameForm button[type="submit"]').is_disabled()
    page.locator('#retryLoginSettings').click()
    page.wait_for_load_state('networkidle')
    assert page.locator('#appDescription').inner_text() == 'Workspace'
    assert page.locator('#version').inner_text() == '3.0'
    assert page.get_by_label('Username', exact=True).get_attribute('placeholder') == 'Please enter your username'
    assert page.locator('#message').is_hidden(), 'Username prompt is duplicated outside the field'
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in to your account'
    assert page.locator('#loginAccountIdentity').is_hidden()
    assert page.locator('#schemeDescription').is_hidden()
    assert_fits(page, 'Sign in')
    if screenshots:
        page.screenshot(path=str(screenshots / 'login-desktop.png'), full_page=True)
    # Invalid identifiers must stay on this step without querying authentication schemes.
    for username in ['<img src=x onerror=window.loginXSS=true>', 'alex smith', 'alex@example.test', 'alex!', 'áléx']:
        before = len(state['writes'])
        page.get_by_label('Username', exact=True).fill(username)
        page.get_by_role('button', name='Continue', exact=True).click()
        assert not page.locator('#username').evaluate('(input) => input.checkValidity()')
        assert page.locator('#usernameForm').is_visible()
        assert len(state['writes']) == before, 'Invalid login reached preAuthorize'
        assert page.locator('#loginAccountName').text_content() == ''
    # Programmatic submit events must also respect HTML validation.
    page.evaluate("document.querySelector('#usernameForm').dispatchEvent(new Event('submit', {cancelable: true}))")
    assert page.locator('#usernameForm').is_visible()
    page.get_by_label('Username', exact=True).fill('alex')
    state['fail_next'].add('preAuthorize')
    page.get_by_role('button', name='Continue', exact=True).click()
    page.wait_for_function("document.querySelector('#message').classList.contains('is-error')")
    assert page.get_by_label('Username', exact=True).is_visible(), 'Failed sign-in lookup left no retry form'
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in to your account'
    page.get_by_role('button', name='Continue', exact=True).click()
    password = page.get_by_label('Account password', exact=True)
    password.wait_for(state='visible')
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in as alex'
    assert page.locator('#loginHeading strong').inner_text() == 'alex'
    assert page.locator('#schemeDescription').inner_text() == 'Password Authentication'
    assert password.get_attribute('placeholder') == 'Please enter your Account password'
    assert page.locator('#message').is_hidden(), 'Password prompt is duplicated outside the field'
    if screenshots:
        page.screenshot(path=str(screenshots / 'login-account-desktop.png'), full_page=True)
    password.fill('wrong-password')
    page.locator('#genericPasswordForm').get_by_role('button', name='Show password').click()
    assert page.get_by_label('Account password', exact=True).get_attribute('type') == 'text'
    page.locator('#genericPasswordForm').get_by_role('button', name='Hide password').click()
    assert page.get_by_label('Account password', exact=True).get_attribute('type') == 'password'
    page.get_by_role('button', name='Sign in', exact=True).click()
    page.wait_for_function("document.querySelector('#message').classList.contains('is-error')")
    assert 'Check your password' in page.locator('#message').inner_text()
    assert page.get_by_label('Account password', exact=True).input_value() == ''
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in as alex'
    for width, height in [(390, 844), (320, 480)]:
        page.set_viewport_size({'width': width, 'height': height})
        assert_fits(page, f'Sign in at {width}px')
        assert page.evaluate("getComputedStyle(document.body).overflowY !== 'hidden'")
    page.evaluate('''() => {
        currentSlot = {details: {description: 'Authenticator code', passwordFunction: 5}};
        showNextSlot();
    }''')
    assert page.get_by_label('Authenticator code', exact=True).get_attribute('placeholder') == 'Please enter your Authenticator code'
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in as alex'
    assert page.locator('#message').is_hidden(), 'OTP prompt is duplicated outside the field'
    assert_fits(page, 'OTP entry prompt')
    page.evaluate("hideAllScreens(); updateTextMessage('Set up your authenticator'); document.querySelector('#changeOtpScreen').classList.remove('d-none')")
    assert page.locator('#changeOtpVerificationCode').get_attribute('inputmode') == 'numeric'
    page.locator('#changeOtpCancelBtn').scroll_into_view_if_needed()
    assert page.locator('#changeOtpCancelBtn').is_visible()
    if screenshots:
        page.screenshot(path=str(screenshots / 'login-mobile-mfa.png'), full_page=True)

    # Explicitly permissive validators still require safe text rendering in the heading.
    state['responses']['getApplicationLoginPublicData'] = api_response('getApplicationLoginPublicData', {})
    state['responses']['getApplicationLoginPublicData']['loginIdentifierPatterns'] = ['']
    for username in ['<img src=x onerror=window.loginXSS=true>', '&lt;b&gt;admin&lt;/b&gt;', 'account' * 40]:
        page.goto('http://portal.test/?app=Workspace')
        page.get_by_label('Username', exact=True).fill(username)
        page.get_by_role('button', name='Continue', exact=True).click()
        page.get_by_label('Account password', exact=True).wait_for(state='visible')
        assert page.locator('#loginAccountName').text_content() == username
        assert page.get_by_role('heading', level=1).inner_text() == 'Sign in as ' + username
        assert page.locator('#loginAccountName *').count() == 0
        assert page.evaluate('window.loginXSS === undefined')
        assert_fits(page, 'Literal account heading on mobile')
        page.get_by_role('button', name='Use a different account', exact=True).click()
        page.get_by_label('Username', exact=True).wait_for(state='visible')
        assert page.get_by_role('heading', level=1).inner_text() == 'Sign in to your account'
        assert page.locator('#loginAccountIdentity').is_hidden()
        assert page.locator('#loginAccountName').text_content() == ''
    # Alternate login fields are accepted without weakening username-only rules.
    settings = state['responses']['getApplicationLoginPublicData']
    settings['loginIdentifierPatterns'] = ['[a-zA-Z0-9_]+', '[a-zA-Z0-9_]+@[a-zA-Z0-9.]+']
    page.goto('http://portal.test/?app=Workspace')
    page.get_by_label('Username', exact=True).fill('alex@example.test')
    page.get_by_role('button', name='Continue', exact=True).click()
    page.get_by_label('Account password', exact=True).wait_for(state='visible')
    assert page.get_by_role('heading', level=1).inner_text() == 'Sign in as alex@example.test'
    for patterns in [[], ['['], None]:
        settings['loginIdentifierPatterns'] = patterns
        page.goto('http://portal.test/?app=Workspace')
        page.locator('#retryLoginSettings').wait_for()
        assert page.locator('#usernameForm button[type="submit"]').is_disabled()
    assert not state['errors'], '\n'.join(state['errors'])
    context.close()
    print('PASS: sign-in, credential failure feedback, and scrollable mobile MFA')


def check_login_branding(browser, screenshots):
    """Verify centered application branding, independent images, fallbacks and safe text."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000})
    state = install_routes(context, 'login')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    source = (WEB.parents[2] / 'src/IdentityManager/iam_default_icons.h').read_text()
    chunks = re.search(r'char USER\[\] =\s*(.*?);\n', source, re.S).group(1)
    image = ''.join(re.findall(r'"([^"]*)"', chunks))
    broken = 'data:image/png;base64,YmFk'
    for label, branding, has_icon, has_logo in [
        ('both', {'icon': image, 'logo': image}, True, True),
        ('icon', {'icon': image}, True, False),
        ('logo', {'logo': image}, False, True),
        ('neither', {}, False, False),
        ('invalid', {'icon': 'javascript:alert(1)', 'logo': 'https://invalid.test/logo.svg'}, False, False),
        ('broken', {'icon': broken, 'logo': broken}, True, False),
    ]:
        state['responses']['getApplicationLoginPublicData'] = {
            'mode': 'DOMAIN', 'loginIdentifierPatterns': ['^[a-zA-Z0-9_]+$'],
            'app': {'name': 'APP_WORKSPACE_INTERNAL', 'description': 'Your shared workspace',
                                     'branding': branding, 'session': {'useSessionCookiesByDefault': True}}}
        page.goto('http://portal.test/?app=Workspace')
        page.wait_for_load_state('networkidle')
        assert page.locator('.login-introduction').count() == 0
        assert page.locator('#appDescription').inner_text() == 'Your shared workspace'
        assert page.title() == 'Your shared workspace · Sign in'
        assert 'APP_WORKSPACE_INTERNAL' not in page.locator('body').inner_text()
        assert page.locator('#applicationLoginLogo').get_attribute('alt') == 'Your shared workspace logo'
        assert page.locator('#applicationLoginIcon').is_visible() == has_icon, label
        assert page.locator('#applicationLoginLogo').is_visible() == has_logo, label
        assert page.locator('#loginBrandMark').is_visible() != has_logo, label
        if has_logo:
            assert page.locator('#applicationLoginLogo').evaluate('(image) => image.naturalWidth > 0')
        if label == 'both':
            icon = page.locator('#applicationLoginIcon').bounding_box()
            name = page.locator('#appDescription').bounding_box()
            assert icon['x'] + icon['width'] <= name['x'], 'Icon does not precede the application name'
        for width, height in [(1440, 1000), (390, 844), (320, 480)]:
            page.set_viewport_size({'width': width, 'height': height})
            assert_fits(page, f'Login branding {label} at {width}px')
            box = page.locator('.login-form-container').bounding_box()
            assert abs(box['x'] + box['width'] / 2 - width / 2) < 2
            if box['height'] + 80 < height:
                assert abs(box['y'] + box['height'] / 2 - height / 2) < 2
        page.set_viewport_size({'width': 1440, 'height': 1000})
        if screenshots and label in ('both', 'neither'):
            page.screenshot(path=str(screenshots / f'login-branding-{label}.png'), full_page=True)

    # Application-controlled strings must remain text, including long identifiers.
    page.evaluate('''() => renderLoginBranding({name: 'APP_WORKSPACE_INTERNAL',
        description: '<img src=x onerror=alert(1)>' + 'long'.repeat(40), branding: {}})''')
    assert page.locator('#appDescription img').count() == 0
    page.set_viewport_size({'width': 320, 'height': 480})
    assert_fits(page, 'Long application identity')
    page.evaluate("renderLoginBranding({name: 'APP_WORKSPACE_INTERNAL', branding: {}})")
    assert page.locator('#appDescription').inner_text() == 'Application'
    assert page.title() == 'Application · Sign in'
    assert not state['errors'], '\n'.join(state['errors'])
    context.close()
    print('PASS: centered login, application icon and logo, image fallbacks and safe branding text')


def check_admin_dashboard(browser, screenshots):
    """Verify the admin landing page, chart, review priorities, refresh and failure states."""
    context = browser.new_context(viewport={'width': 1600, 'height': 1100}, reduced_motion='reduce')
    state = install_routes(context, 'admin')
    page = context.new_page()
    page.clock.install()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/')
    page.wait_for_function("document.querySelector('#adminDashboard').getAttribute('aria-busy') === 'false'")
    assert page.url == 'http://portal.test/', 'Administration redirected away from its dashboard'
    assert page.locator('h1').inner_text() == 'Dashboard'
    assert page.locator('#mainview-dashboard-link').get_attribute('aria-current') == 'page'
    assert page.locator('[data-metric="accounts.total"]').inner_text().replace(',', '') == '1284'
    assert page.locator('[data-metric="sessions.onlineAccounts"]').inner_text() == '73'
    assert page.locator('#dashboardSecurityChecks article').count() == 10
    assert page.locator('#dashboardSecurityChecks article').first.locator('h3').inner_text() == 'Applications missing token keys'
    page.locator('#showPassingChecks').check()
    assert page.locator('#dashboardSecurityChecks article').count() == 14
    assert page.locator('.dashboard-check-passing').count() == 4
    page.locator('#showPassingChecks').uncheck()
    page.locator('.dashboard-chart-data summary').click()
    assert page.locator('#dashboardActivityRows tr').count() == 7
    assert page.locator('#dashboardActivityRows tr').last.inner_text().endswith('326\t17')
    page.locator('.dashboard-chart-data summary').click()
    page.evaluate('window.scrollTo(0, 0)')
    assert_fits(page, 'Admin dashboard desktop')
    if screenshots:
        page.screenshot(path=str(screenshots / 'admin-dashboard-desktop.png'), full_page=True)
    for width in (390, 320):
        page.set_viewport_size({'width': width, 'height': 844})
        assert_fits(page, f'Admin dashboard {width}px')
    if screenshots:
        page.screenshot(path=str(screenshots / 'admin-dashboard-mobile.png'), full_page=True)

    state['fail_next'].add('getDashboard')
    page.locator('#refreshDashboard').click()
    page.locator('#dashboardError').wait_for(state='visible')
    assert 'out of date' in page.locator('#dashboardUpdated').inner_text()
    assert page.locator('[data-metric="sessions.onlineAccounts"]').inner_text() == '73'
    page.locator('#refreshDashboard').click()
    page.locator('#dashboardError').wait_for(state='hidden')
    assert 'dashboard-stale' not in page.locator('#adminDashboard').get_attribute('class')

    # A structurally incomplete success must also show the failure state.
    state['responses']['getDashboard'] = {}
    page.locator('#refreshDashboard').click()
    page.locator('#dashboardError').wait_for(state='visible')
    empty = api_response('getDashboard', {})
    for section in ('accounts', 'sessions', 'credentials', 'configuration', 'activity'):
        empty[section] = {key: 0 for key in empty[section]}
    for entry in empty['daily']:
        entry.update(signIns=0, failedChecks=0)
    state['responses']['getDashboard'] = empty
    page.locator('#refreshDashboard').click()
    page.wait_for_function("document.querySelector('#dashboardFindingCount').textContent === '0'")
    assert 'All 14 configured checks passed' in page.locator('#dashboardSecurityStatus').inner_text()
    assert page.locator('#dashboardActivityEmpty').is_visible()
    assert not page.locator('#dashboardSecurityChecks article').count()
    assert page.locator('[data-metric="accounts.total"]').inner_text() == '0'

    # Exercise the minute timer without delaying the suite for a real minute.
    previous = state['reads'].count('getDashboard')
    with page.expect_response('**/api/v1/getDashboard*'):
        page.clock.fast_forward(60000)
    page.wait_for_function("document.querySelector('#adminDashboard').getAttribute('aria-busy') === 'false'")
    assert state['reads'].count('getDashboard') == previous + 1
    page.route('**/api/v1/getDashboard*', lambda route: route.fulfill(status=403, json={'message': 'Forbidden'}))
    page.goto('http://portal.test/index.html')
    page.locator('#dashboardError').wait_for(state='visible')
    assert 'read permissions' in page.locator('#dashboardError').inner_text()
    assert page.locator('#refreshDashboard').is_disabled()
    assert page.locator('#mainview-dashboard-link').get_attribute('aria-current') == 'page'
    assert not state['errors'], '\n'.join(state['errors'])
    assert not state['writes'], 'Dashboard performed an unexpected write'
    context.close()
    print('PASS: admin dashboard statistics, security priorities, mobile layout, refresh, empty and error states')


def check_performance(browser, screenshots):
    """Check actual resource charts, missing values, resolution races, errors and mobile layout."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
    state = install_routes(context, 'admin')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/performance')
    page.wait_for_function('document.querySelector("#resource-status-daemon").textContent === "Sensing"')
    assert page.locator('h1').inner_text() == 'Performance'
    assert page.locator('#mainview-performance-link').get_attribute('aria-current') == 'page'
    assert page.locator('.resource-chart').count() == 8
    assert '9 %' in page.locator('#resource-readout-cpu').inner_text()
    assert '32 MiB' in page.locator('#resource-readout-memory').inner_text()
    assert '42 %' in page.locator('#resource-readout-systemmemory').inner_text()
    path = page.locator('#resource-chart-cpu path').get_attribute('d')
    assert path.count('M') == 2 and path.count('L') == 1, 'Missing CPU samples were bridged'
    assert page.locator('#resource-chart-io path[stroke-dasharray="6 4"]').count() == 1
    assert page.locator('#resource-chart-storage path').first.get_attribute('d') == '', 'Unavailable I/O was fabricated'
    chart = page.locator('#resource-chart-cpu')
    chart.focus()
    chart.press('Home')
    assert '0 %' in page.locator('#resource-readout-cpu').inner_text(), 'Zero CPU was treated as unavailable'
    chart.press('ArrowRight')
    assert 'Unavailable' in page.locator('#resource-readout-cpu').inner_text()
    chart.press('End')
    assert '9 %' in page.locator('#resource-readout-cpu').inner_text()
    for resolution in ('1m', '60m', '3s'):
        with page.expect_response('**/api/v1/getResourceHistory*'):
            page.locator('#resource-resolution').select_option(resolution)
        page.wait_for_function('document.querySelector("#resource-status-daemon").textContent === "Sensing"')
        assert '4 / 300 samples' in page.locator('#resource-samples-daemon').inner_text()
    custom_interval = api_response('getResourceHistory', {'resolution': '3s'})
    custom_interval['intervalSeconds'] = 7
    state['responses']['getResourceHistory'] = custom_interval
    with page.expect_response('**/api/v1/getResourceHistory*'):
        page.locator('#resource-refresh').click()
    page.wait_for_function('document.querySelector("#resource-resolution option:checked").textContent.includes("7 s")')
    assert page.locator('#resource-error').is_hidden(), 'Configured sampling interval was rejected'
    del state['responses']['getResourceHistory']
    if screenshots:
        page.screenshot(path=str(screenshots / 'admin-performance-desktop.png'), full_page=True)
    for width in (1024, 390, 320):
        page.set_viewport_size({'width': width, 'height': 844})
        assert_fits(page, f'Performance {width}px')
    if screenshots:
        page.screenshot(path=str(screenshots / 'admin-performance-mobile.png'), full_page=True)
    page.set_viewport_size({'width': 1440, 'height': 1000})
    state['fail_next'].add('getResourceHistory')
    page.locator('#resource-refresh').click()
    page.locator('#resource-error').wait_for(state='visible')
    assert 'resource-stale' in page.locator('#resource-dashboard').get_attribute('class')
    page.locator('#resource-refresh').click()
    page.locator('#resource-error').wait_for(state='hidden')
    assert 'resource-stale' not in page.locator('#resource-dashboard').get_attribute('class')
    # Empty startup histories must clear charts while preserving unavailable counters.
    empty = api_response('getResourceHistory', {})
    empty.update(latest=None, samples=[])
    state['responses']['getResourceHistory'] = empty
    page.locator('#resource-refresh').click()
    page.wait_for_function('document.querySelector("#resource-status-daemon").textContent === "Starting sensor"')
    assert page.locator('#resource-chart-cpu path').get_attribute('d') == ''
    assert 'Unavailable' in page.locator('#resource-readout-cpu').inner_text()
    state['responses']['getResourceHistory'] = {}
    page.locator('#resource-refresh').click()
    page.locator('#resource-error').wait_for(state='visible')
    del state['responses']['getResourceHistory']
    # Keep a request pending while the user changes resolution; its response must be discarded.
    pending = []
    page.route('**/api/v1/getResourceHistory*', lambda route: pending.append(route))
    page.locator('#resource-refresh').click()
    page.wait_for_timeout(100)
    page.locator('#resource-resolution').select_option('1m')
    assert page.locator('#resource-chart-cpu path').get_attribute('d') == ''
    pending[0].fulfill(json=api_response('getResourceHistory', {}))
    page.wait_for_timeout(100)
    assert len(pending) == 2
    assert page.locator('#resource-status-daemon').inner_text() == 'Unavailable'
    pending[1].fulfill(json=api_response('getResourceHistory', {'resolution': '1m'}))
    page.wait_for_function('document.querySelector("#resource-status-daemon").textContent === "Sensing"')
    page.unroute('**/api/v1/getResourceHistory*')
    page.route('**/api/v1/getResourceHistory*', lambda route: route.fulfill(status=403, json={'message': 'Forbidden'}))
    page.locator('#resource-refresh').click()
    page.locator('#resource-error').wait_for(state='visible')
    assert 'CONFIG_READ' in page.locator('#resource-error').inner_text()
    assert page.locator('#resource-refresh').is_disabled()
    assert not state['errors'], state['errors']
    assert not state['writes'], 'Performance screen issued a write'
    context.close()
    print('PASS: performance charts, missing samples, keyboard inspection, resolutions, mobile layout and errors')


def check_global_settings(browser, screenshots):
    """Check typed saves, restart warnings, conflicts, failures, confirmation and responsive layout."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1100}, reduced_motion='reduce')
    state = install_routes(context, 'admin')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    saved = global_settings_response()
    state['responses']['getGlobalSettings'] = saved

    def update(route):
        """Model revision-aware saved settings while keeping the active snapshot unchanged."""
        payload = route.request.post_data_json
        state['writes'].append({'endpoint': 'updateGlobalSettings', 'data': payload})
        if payload['revision'] != saved['revision']:
            route.fulfill(status=409, json={'message': 'Settings changed. Reload before saving.'})
            return
        for setting in saved['settings']:
            setting['value'] = payload['values'][setting['key']]
        saved['revision'] += 1
        saved['restartRequired'] = any(setting['value'] != setting['activeValue'] for setting in saved['settings'])
        route.fulfill(json=saved)

    page.route('**/api/v1/updateGlobalSettings', update)
    page.goto('http://portal.test/global-settings')
    page.wait_for_function('document.querySelector("#global-settings").getAttribute("aria-busy") === "false"')
    assert page.locator('#mainview-global-settings-link').get_attribute('aria-current') == 'page'
    assert page.locator('#settings-save').is_disabled()
    assert page.locator('[data-setting]').count() == 11
    assert 'AppVars' not in page.locator('#settings-fields').inner_text()
    assert 'Accounts await administrator approval' in page.locator('#settings-fields').inner_text()
    display = page.get_by_label('User display format', exact=True)
    hostile = '<img src=x onerror=window.settingsXSS=true> {{USERNAME}}'
    display.fill(hostile)
    page.get_by_label('Allow user registration', exact=True).check()
    samples = page.get_by_label('Samples per resolution', exact=True)
    samples.fill('0')
    assert not samples.evaluate('(input) => input.checkValidity()')
    samples.fill('500')
    assert page.locator('#settings-restart').is_disabled(), 'Restart allowed unsaved changes'
    assert page.locator('#settings-save').inner_text() == 'Save'
    assert page.locator('#settings-restart').bounding_box()['y'] < display.bounding_box()['y']
    page.locator('#settings-save-restart').click()
    page.locator('#restart-confirmation').wait_for(state='visible')
    page.locator('#restart-confirmation').get_by_role('button', name='Cancel', exact=True).click()
    page.wait_for_function('!document.querySelector("#restart-confirmation").classList.contains("show")')
    page.wait_for_function('document.querySelector("#settings-save").disabled')
    page.locator('#settings-restart-notice').wait_for()
    assert '3 saved settings' in page.locator('#settings-restart-notice').inner_text()
    assert page.locator('#settings-fields img').count() == 0
    assert page.evaluate('window.settingsXSS === undefined')
    assert state['writes'][-1]['data']['values']['ResourceMonitor.SamplesPerSeries'] == 500
    assert state['writes'][-1]['data']['values']['LoginPortal.Registration.AllowSelfRegistration'] is True
    assert display.input_value() == hostile
    for width in (1440, 390, 320):
        page.set_viewport_size({'width': width, 'height': 1100})
        assert_fits(page, f'Global settings {width}px')
    if screenshots:
        page.screenshot(path=str(screenshots / 'admin-global-settings-mobile.png'), full_page=True)
    # Saving stale settings preserves edits, and a reload recovers the current revision.
    saved['revision'] += 1
    display.fill('{{FIRSTNAME}}')
    page.locator('#settings-save').click()
    page.locator('#settings-error').wait_for()
    assert 'Reload before saving' in page.locator('#settings-error').inner_text()
    assert display.input_value() == '{{FIRSTNAME}}'
    page.locator('#settings-reload').click()
    page.wait_for_function('document.querySelector("#settings-error").hidden')
    assert display.input_value() == hostile
    # A write denial keeps the page readable and never schedules a restart.
    page.route('**/api/v1/restartService', lambda route: route.fulfill(status=403, json={'message': 'Forbidden'}))
    page.locator('#settings-restart').click()
    page.locator('#restart-confirmation').get_by_role('button', name='Cancel', exact=True).click()
    page.wait_for_function('!document.querySelector("#restart-confirmation").classList.contains("show")')
    assert all(write['endpoint'] != 'restartService' for write in state['writes'])
    page.locator('#settings-restart').click()
    page.locator('#settings-confirm-restart').click()
    page.locator('#settings-error').wait_for()
    assert 'CONFIG_WRITE' in page.locator('#settings-error').inner_text()
    page.locator('#restart-confirmation .btn-close').click()
    page.wait_for_function('!document.querySelector("#restart-confirmation").classList.contains("show")')
    page.goto('http://portal.test/global-settings')
    page.wait_for_function('document.querySelector("#global-settings").getAttribute("aria-busy") === "false"')
    page.unroute('**/api/v1/restartService')
    state['responses']['restartService'] = {'restartPending': True}
    page.locator('#settings-restart').click()
    page.locator('#settings-confirm-restart').click()
    page.wait_for_function('document.querySelector("#settings-status").textContent.startsWith("Restart requested")')
    assert state['writes'][-1] == {'endpoint': 'restartService', 'data': {'confirm': True}}
    assert page.locator('#settings-save').is_disabled()
    assert page.locator('#settings-restart').is_disabled()
    saved['restartPending'] = True
    page.wait_for_timeout(1700)
    assert page.locator('#settings-restart').is_disabled()
    saved['revision'] += 100
    saved['restartPending'] = False
    saved['restartRequired'] = False
    for setting in saved['settings']:
        setting['activeValue'] = setting['value']
    with page.expect_navigation():
        page.wait_for_timeout(3000)
    page.wait_for_function('document.querySelector("#global-settings").getAttribute("aria-busy") === "false"')
    assert page.locator('#settings-restart').is_enabled()
    assert page.locator('#settings-restart-notice').is_hidden()
    assert not state['errors'], state['errors']
    context.close()
    print('PASS: global settings types, save, restart status, safe text, conflicts, permissions, confirmation and mobile layout')


def check_session_initialization(browser):
    """Check immediate session data, plain app initialization, renewal and logout."""
    context = browser.new_context()
    state = install_routes(context, 'user')
    state['responses']['getUserPublicData'] = {'displayName': '<b>Alex</b>', 'logins': ['alex'], 'maxAge': 5}
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.route('**/login/', lambda route: route.fulfill(content_type='text/html', body='Signed out'))
    page.goto('http://portal.test/credentials', wait_until='domcontentloaded')
    assert page.evaluate('typeof ufad3SessionReady') == 'undefined'
    assert page.evaluate('ajaxLoadInfo.constructor.name') == 'Function'
    assert not {'getUserPublicData', 'getApplicationPublicData'} & set(state['reads'])
    page.locator('#cred-card-0').wait_for()
    page.wait_for_function('maxAgeVar === 3600')
    assert page.locator('#welcome').inner_text() == '<b>Alex</b>'
    assert not page.locator('#welcome b').count()
    assert [write['endpoint'] for write in state['writes']] == ['refreshAccessToken']
    page.evaluate('logout()')
    page.wait_for_url('**/login/')
    assert state['writes'][-1]['endpoint'] == 'logout'
    assert not state['errors'], '\n'.join(state['errors'])
    context.close()

    context = browser.new_context()
    state = install_routes(context, 'user')
    page = context.new_page()
    page.route('http://portal.test/', lambda route: route.fulfill(content_type='text/html', body='Session renewed'))
    page.route('**/auth/retokenize/', lambda route: route.fulfill(content_type='text/html', body='''
        <script src="/auth/assets/js/auth.js"></script><script>retokenizeAccessToken();</script>'''))
    page.goto('http://portal.test/auth/retokenize/')
    page.wait_for_url('http://portal.test/')
    assert not state['reads'], 'Renewal page requested account data without an access token'
    assert [write['endpoint'] for write in state['writes']] == ['refreshAccessToken']
    context.close()
    print('PASS: immediate session data, plain app initialization, refresh scheduling, logout and token-free renewal')


def check_admin_logs(browser, screenshots):
    """Exercise global log search, pagination, safe details, export, filters and recovery."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
    state = install_routes(context, 'admin')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    for route, endpoint in [('logged-in-users', 'searchLoggedInUsers'), ('login-history', 'searchLoginHistory'),
                            ('authentication-events', 'searchAuthenticationEvents'), ('security-audit', 'searchSecurityAudit')]:
        page.goto('http://portal.test/' + route)
        page.wait_for_function('document.querySelector("#admin-logs").getAttribute("aria-busy") === "false"')
        assert page.locator('#log-rows tr').count() == 25, route
        assert page.locator('#log-error').is_hidden(), route
        assert_fits(page, route)
        page.locator('#log-next').click()
        page.wait_for_function('document.querySelector("#log-previous").disabled === false')
        assert state['searches'][-1]['start'] == 25
        page.locator('#log-search').fill('log_%')
        page.get_by_role('button', name='Apply filters', exact=True).click()
        page.wait_for_function('document.querySelector("#admin-logs").getAttribute("aria-busy") === "false"')
        assert state['searches'][-1]['start'] == 0 and state['searches'][-1]['search'] == 'log_%'
        page.locator('#log-rows summary').first.click()
        assert '<img' in page.locator('#log-rows details').first.inner_text()
        assert page.locator('#log-rows img').count() == 0
        assert page.evaluate('window.logXSS === undefined')
        with page.expect_download() as download_info:
            page.locator('#log-export').click()
        exported = json.loads(Path(download_info.value.path()).read_text())
        assert len(exported['data']) == 25 and exported['filters']['search'] == 'log_%'
        assert exported['filters']['start'] == 0
        if route == 'authentication-events':
            assert page.locator('#log-app-label').is_hidden()
            page.locator('#log-status').select_option('failed')
        elif route == 'security-audit':
            page.locator('#log-category').select_option('roles')
            page.locator('#log-status').select_option('CREATE')
        else:
            page.locator('#log-status').select_option('idle')
        page.get_by_role('button', name='Apply filters', exact=True).click()
        page.wait_for_function('document.querySelector("#admin-logs").getAttribute("aria-busy") === "false"')
        assert page.locator('#log-rows tr').count() == (25 if route == 'security-audit' else 14)
        if route == 'security-audit':
            assert state['searches'][-1]['category'] == 'roles'
        page.locator('#log-search').fill('no-match-for-this-query')
        page.get_by_role('button', name='Apply filters', exact=True).click()
        page.get_by_text('No log records match these filters.', exact=True).wait_for()
        assert page.locator('#log-export').is_disabled()
        page.get_by_role('button', name='Reset filters', exact=True).click()
        page.wait_for_function('document.querySelector("#log-rows").children.length === 25')
        page.locator('#log-from').fill('2026-11-28T13:00')
        page.locator('#log-to').fill('2026-11-28T12:00')
        before = len(state['searches'])
        page.get_by_role('button', name='Apply filters', exact=True).click()
        assert len(state['searches']) == before
        assert not page.locator('#log-to').evaluate('(input) => input.checkValidity()')
        page.locator('#log-to').fill('2026-11-29T12:00')
        page.get_by_role('button', name='Apply filters', exact=True).click()
        page.wait_for_function('document.querySelector("#admin-logs").getAttribute("aria-busy") === "false"')
        assert isinstance(state['searches'][-1]['from'], int)
        assert state['searches'][-1]['from'] <= state['searches'][-1]['to']
        state['fail_next'].add(endpoint)
        page.locator('#log-refresh').click()
        page.locator('#log-error').wait_for()
        assert page.locator('#log-export').is_disabled()
        page.locator('#log-refresh').click()
        page.wait_for_function('document.querySelector("#log-error").hidden')
        page.set_viewport_size({'width': 390, 'height': 844})
        assert_fits(page, route + ' mobile')
        if screenshots:
            page.screenshot(path=str(screenshots / f'admin-{route}-mobile.png'), full_page=True)
        page.set_viewport_size({'width': 1440, 'height': 1000})
        if screenshots:
            page.screenshot(path=str(screenshots / f'admin-{route}-desktop.png'), full_page=True)
    assert not state['writes'], 'Log browsing issued a mutation'
    assert not state['errors'], state['errors']
    context.close()
    print('PASS: admin log views, literal filters, paging, details, JSON export, dates, mobile layout and errors')


def main():
    """Run actual Bootstrap, jQuery and DataTables against all portal templates."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chrome', default=shutil.which('google-chrome') or shutil.which('chromium'))
    parser.add_argument('--screenshots', type=Path)
    args = parser.parse_args()
    if not args.chrome:
        parser.error('Chrome or Chromium is required')
    if not (WEB / 'global/assets/js/bootstrap.bundle.min.js').is_file():
        parser.error('Run npm run build-assets in var/www first')
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chrome, headless=True, args=['--no-sandbox'])
        try:
            check_portal(browser, 'admin', args.screenshots)
            check_admin_dashboard(browser, args.screenshots)
            check_performance(browser, args.screenshots)
            check_global_settings(browser, args.screenshots)
            check_admin_logs(browser, args.screenshots)
            check_portal(browser, 'user', args.screenshots)
            check_login(browser, args.screenshots)
            check_login_branding(browser, args.screenshots)
            check_session_initialization(browser)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
