"""Exercise application child editors, tab resets and delayed responses in Chrome.

Requires the same Playwright and web assets as browser_interface.py.
"""

import json
from urllib.parse import unquote, urlparse

from browser_interface import api_response, install_routes
from playwright.sync_api import sync_playwright


def main():
    """Drive real edit actions and ensure repeated openings never retain another item's state."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path='/usr/bin/google-chrome', headless=True,
                                             args=['--no-sandbox'])
        context = browser.new_context(reduced_motion='reduce')
        state = install_routes(context, 'admin')
        app = api_response('getApplicationInfo', {'appName': 'Workspace'})
        app['activities'] = [dict(name=name, description=name + ' details', parentActivity='',
                                  defaultSchemeID=1, defaultSchemeDescription='Password') for name in ('LOGIN', 'VERIFY')]
        state['responses']['getApplicationInfo'] = app
        page = context.new_page()
        page.on('pageerror', lambda error: state['errors'].append(str(error)))
        pending = []
        hold = False

        def activity_response(name):
            """Return distinct activity details and scheme assignments."""
            return {'details': {'description': name + ' details', 'parentActivity': ''},
                    'allActivities': [{'name': 'LOGIN'}, {'name': 'VERIFY'}],
                    'schemes': [{'id': 1, 'name': 'Password'}],
                    'leftSchemes': [{'id': 2, 'name': 'MFA'}], 'defaultScheme': 1}

        def activity_read(route):
            """Allow a selected read to finish after another edit has started."""
            args = json.loads(unquote(urlparse(route.request.url).query))
            if hold:
                pending.append((route, args['activityName']))
            else:
                route.fulfill(json=activity_response(args['activityName']))

        page.route('**/api/v1/getActivityInfo*', activity_read)
        page.route('**/api/v1/getRoleInfo*', lambda route: route.fulfill(json={
            'details': {'description': 'Role details'}, 'scopes': {'usedScopes': [], 'unusedScopes': []},
            'accounts': ['alice', 'bob']}))
        page.goto('http://portal.test/applications')
        page.wait_for_load_state('networkidle')
        page.locator('#applicationsTable tbody tr').filter(has_text='Workspace').get_by_role(
            'button', name='Edit:').click()
        page.wait_for_function("document.querySelector('#modalEditApplication').classList.contains('show')")
        page.wait_for_timeout(400)
        page.locator('#activities-tab').click()

        def open_activity(index):
            """Use the application's actual activity edit button."""
            page.locator('#tbody-applicationActivities tr').nth(index).locator('button').first.click()
            page.locator('#modalEditActivity').wait_for(state='visible')
            page.wait_for_timeout(400)

        def close_child(selector):
            """Escape must restore the parent with a single modal and backdrop."""
            page.keyboard.press('Escape')
            page.locator(selector).wait_for(state='hidden')
            page.locator('#modalEditApplication').wait_for(state='visible')
            page.wait_for_timeout(400)
            assert page.locator('.modal.show').count() == 1
            assert page.locator('.modal-backdrop').count() == 1
            assert page.locator('#activities').is_visible()

        open_activity(0)
        assert page.locator('#activityEditDetails').is_visible(), 'First activity opened with empty Details'
        assert page.locator('#activityDescription').input_value() == 'LOGIN details'
        assert page.locator('#parentActivity option').all_text_contents() == ['None', 'VERIFY']
        page.locator('#activityDescription').fill('Unsaved changes')
        assert page.locator('#modifyActivityDetailsButtons').is_visible()
        page.locator('#activityEditSchemes-tab').click()
        assert page.locator('#defaultSchemeRadio-0').is_checked()
        close_child('#modalEditActivity')
        open_activity(1)
        assert page.locator('#activityEditDetails').is_visible(), 'Activity retained the previous tab'
        assert page.locator('#activityDescription').input_value() == 'VERIFY details'
        assert page.locator('#modifyActivityDetailsButtons').is_hidden()
        assert page.locator('#activityEditDetails-tab').get_attribute('aria-selected') == 'true'
        assert page.locator('#activityEditSchemes-tab').get_attribute('aria-selected') == 'false'

        # A discarded older read must not overwrite the latest reload of the same activity.
        hold = True
        page.evaluate('populateActivity()')
        page.wait_for_timeout(100)
        assert len(pending) == 1
        assert page.locator('#activityDescription').is_hidden(), 'Old fields remain editable during loading'
        hold = False
        page.evaluate('populateActivity()')
        page.wait_for_function("document.querySelector('#activityDescription').value === 'VERIFY details'")
        route, name = pending.pop()
        stale = activity_response(name)
        stale['details']['description'] = 'STALE'
        route.fulfill(json=stale)
        page.wait_for_timeout(150)
        assert page.locator('#activityDescription').input_value() == 'VERIFY details'

        # Read failure hides stale data and supports a local retry.
        page.route('**/api/v1/getActivityInfo*', lambda route: route.fulfill(status=503, json={}))
        page.evaluate('populateActivity()')
        page.locator('#modalEditActivity .editor-feedback button').wait_for(state='visible')
        assert page.locator('#activityDescription').is_hidden()
        page.unroute('**/api/v1/getActivityInfo*')
        page.route('**/api/v1/getActivityInfo*', activity_read)
        page.locator('#modalEditActivity .editor-feedback button').click()
        page.locator('#activityDescription').wait_for(state='visible')
        # The two-step save must keep its original target if the user opens another activity meanwhile.
        writes = []
        saved = []
        page.route('**/api/v1/updateActivityDescription', lambda route: writes.append(route))
        page.route('**/api/v1/updateActivityParentActivity', lambda route: (
            saved.append(route.request.post_data_json), route.fulfill(json={})))
        page.locator('#activityDescription').fill('Updated details')
        page.locator('#modifyActivityDetailsButtons .btn-primary').click()
        page.wait_for_timeout(100)
        assert len(writes) == 1
        close_child('#modalEditActivity')
        open_activity(0)
        writes.pop().fulfill(json={})
        page.wait_for_timeout(200)
        assert saved == [{'appName': 'Workspace', 'activityName': 'VERIFY', 'parentActivityName': ''}]
        assert page.locator('#activityDescription').input_value() == 'LOGIN details'
        close_child('#modalEditActivity')

        # Roles share the same lifecycle and their accounts must replace, not append.
        for iteration in range(2):
            page.evaluate("loadAndEditRole(btoa('Readers'))")
            page.locator('#modalEditRole').wait_for(state='visible')
            page.wait_for_timeout(400)
            assert page.locator('#roleEditDetails').is_visible()
            assert page.locator('#roleDescription').input_value() == 'Role details'
            assert page.locator('#roleAccounts tr').count() == 2
            page.evaluate('populateRole()')
            page.locator('#roleDescription').wait_for(state='visible')
            assert page.locator('#roleAccounts tr').count() == 2, 'Role account rows accumulated'
            page.locator('#roleEditAccounts-tab').click()
            close_child('#modalEditRole')

        # No child editor may share a tab container ID with its siblings.
        assert page.locator('[id="myTabContent"]').count() == 1

        # The scheme editor previously searched for anchor tabs, although its tabs are buttons.
        page.goto('http://portal.test/authentication-schemes')
        page.wait_for_load_state('networkidle')
        page.route('**/api/v1/listAuthenticationSlotsUsedByScheme*', lambda route: route.fulfill(
            json={'usedSlots': [], 'leftSlots': []}))
        page.evaluate('''() => {
            editAuthScheme(1);
            bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditAuthScheme')).show();
        }''')
        page.locator('#detailsEdit').wait_for(state='visible')
        page.wait_for_timeout(400)
        page.locator('#advanced-tab-edit').click()
        page.locator('#modalEditAuthScheme .btn-close').click()
        page.locator('#modalEditAuthScheme').wait_for(state='hidden')
        page.evaluate('''() => {
            editAuthScheme(1);
            bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditAuthScheme')).show();
        }''')
        page.locator('#detailsEdit').wait_for(state='visible')
        assert page.locator('#details-tab-edit').get_attribute('aria-selected') == 'true'
        assert page.locator('#advanced-tab-edit').get_attribute('aria-selected') == 'false'

        # Account details and credentials must also reject results from the previous selection.
        page.goto('http://portal.test/accounts')
        page.wait_for_load_state('networkidle')
        old_reads = []

        def account_read(route):
            """Delay the first account's fields while allowing the second account to load."""
            args = json.loads(unquote(urlparse(route.request.url).query))
            endpoint = urlparse(route.request.url).path.rsplit('/', 1)[-1]
            if args.get('accountUUID') == 'account-0':
                old_reads.append((route, endpoint))
            else:
                route.fulfill(json=api_response(endpoint, args))

        for endpoint in ('getAccountFlags', 'getAccountDetailFieldsValues', 'getAccountCredentialSlots'):
            page.route('**/api/v1/' + endpoint + '*', account_read)
        page.evaluate("loadAndEditAccount(btoa('account-0'))")
        page.wait_for_timeout(300)
        assert len(old_reads) == 3
        page.evaluate("loadAndEditAccount(btoa('account-1'))")
        page.wait_for_function("document.querySelectorAll('#detailsTable tr').length > 0")
        page.wait_for_timeout(200)
        before = page.locator('#detailsTable').inner_html()
        flags = page.locator('#isEnabledEdit').is_checked()
        for route, endpoint in old_reads:
            payload = {'enabled': not flags, 'blocked': True} if endpoint == 'getAccountFlags' else []
            route.fulfill(json=payload)
        page.wait_for_timeout(200)
        assert page.locator('#isEnabledEdit').is_checked() == flags
        assert page.locator('#detailsTable').inner_html() == before
        assert not state['errors'], '\n'.join(state['errors'])
        context.close()
        browser.close()
    print('PASS: activity/role first open, tab reset, dirty state, loading, retry, stale reads and modal return')


if __name__ == '__main__':
    main()
