"""Exercise registration and pending-account approval using actual portal pages and scripts."""

import hashlib
import json
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright
from browser_interface import install_routes, api_response


def public_registration(browser):
    """Verify real worker execution, dynamic fields, delayed retries, safe suggestions and success."""
    context = browser.new_context()
    state = install_routes(context, 'login')
    state['responses']['getApplicationLoginPublicData'] = {
        'registrationEnabled': False, 'loginIdentifierPatterns': ['^[a-zA-Z0-9_]+$'],
        'app': {'name': 'A', 'session': {'useSessionCookiesByDefault': True}}}
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/?app=A&redirectURI=L2FwcA==')
    page.wait_for_load_state('networkidle')
    assert not page.locator('#registrationLink').is_visible()
    state['responses']['getApplicationLoginPublicData']['registrationEnabled'] = True
    page.reload()
    page.locator('#registrationLink').wait_for(state='visible')
    assert page.locator('#registrationLink').get_attribute('href') == 'register.html?app=A&redirectURI=L2FwcA=='
    state['responses']['getApplicationLoginPublicData']['registrationEnabled'] = False
    page.goto('http://portal.test/register.html?app=A&redirectURI=L2FwcA==')
    page.get_by_text('User registration is disabled.', exact=True).wait_for()
    assert not page.locator('#startRegistration').is_visible()
    state['responses']['getApplicationLoginPublicData']['registrationEnabled'] = True
    page.reload()
    page.locator('#startRegistration').wait_for(state='visible')
    assert page.locator('#registrationBack').get_attribute('href') == './?app=A&redirectURI=L2FwcA=='
    hostile = '<img src=x onerror="window.registrationXSS=true">'
    fields = [
        dict(name='USERNAME', description='Username', fieldType='TEXTLINE', isOptionalField=False, isLoginIdentifier=True),
        dict(name='EMAIL', description='Email', fieldType='EMAIL', isOptionalField=False),
        dict(name='BIO', description=hostile, fieldType='TEXTAREA', isOptionalField=True),
        dict(name='CHECK', description='Updates', fieldType='CHECKBOX', isOptionalField=True)]
    for index, field in enumerate(fields):
        field.update(orderPriority=index, groupName='Profile', groupOrderPriority=0, extendedAttributes={})
    slots = [dict(slotId=1, details=dict(description='Password', passwordFunction=1, strengthJSONValidator={'enabled': True, 'minLength': 8})),
             dict(slotId=2, details=dict(description='Second password', passwordFunction=4, strengthJSONValidator={})),
             dict(slotId=7, details=dict(description='Authenticator', passwordFunction=5, strengthJSONValidator={}))]
    state['responses']['getRegistrationData'] = {'fields': fields, 'slots': slots}
    submissions = []
    proofs = []
    round_number = 0
    force_expired = False

    def registration(route):
        """Validate the worker's real solution and emulate server-delayed conflict and success responses."""
        nonlocal round_number
        endpoint = urlparse(route.request.url).path.rsplit('/', 1)[-1]
        body = route.request.post_data_json or {}
        if endpoint == 'getRegistrationChallenge':
            route.fulfill(json={'challengeId': 'challenge', 'nonce': 'browser-registration', 'difficulty': 2, 'expiresIn': 120})
        elif endpoint == 'solveRegistrationChallenge':
            assert hashlib.sha256(('browser-registration:' + body['solution']).encode()).hexdigest().startswith('00')
            proofs.append(body)
            route.fulfill(json={'registrationToken': 'registration-only-jwt', 'expiresIn': 300})
        elif endpoint == 'registerAccount':
            if force_expired:
                route.fulfill(status=403, json={'error': 'registration_token_expired', 'message': 'Registration token expired. Please start registration again.'})
                return
            assert route.request.headers.get('authorization') == 'Bearer registration-only-jwt'
            submissions.append(body)
            if len(submissions) % 2:
                route.fulfill(json={'pending': True, 'retryAfterSeconds': 1})
            elif round_number == 0:
                round_number += 1
                route.fulfill(status=409, json={'error': 'value_unavailable', 'message': 'Username is already in use.', 'suggestions': {'USERNAME': 'available-user'}})
            else:
                route.fulfill(json={'created': True, 'confirmed': False, 'message': 'Your account was created and is awaiting administrator confirmation.'})
        else:
            route.fallback()

    page.route('**/api/v1/*', registration)
    page.locator('#startRegistration').click()
    page.locator('#registrationForm').wait_for(state='visible')
    assert len(proofs) == 1
    assert page.locator('#registrationFields img').count() == 0
    assert page.get_by_text(hostile, exact=False).count() == 1
    page.get_by_label('Username *', exact=True).fill('taken-user')
    page.get_by_label('Email *', exact=True).fill('new@example.test')
    page.get_by_label('Password *', exact=True).fill('StrongPassword9!')
    page.get_by_label('Confirm Password *', exact=True).fill('different')
    page.get_by_label('Second password *', exact=True).fill('SecondPassword9!')
    page.get_by_label('Confirm Second password *', exact=True).fill('SecondPassword9!')
    page.get_by_label('Authenticator verification code *').fill('123456')
    page.get_by_role('button', name='Create account', exact=True).click()
    page.get_by_text('Passwords do not match: Password', exact=True).wait_for()
    assert not submissions
    page.get_by_label('Confirm Password *', exact=True).fill('StrongPassword9!')
    page.get_by_role('button', name='Create account', exact=True).click()
    page.get_by_role('button', name='Use available-user', exact=True).wait_for()
    assert submissions[0] == submissions[1]
    assert submissions[0]['fieldValues']['CHECK'] == 'false'
    assert set(submissions[0]['credentials']) == {'1', '2', '7'}
    assert len(submissions[0]['credentials']['7']['secret']) >= 16
    assert page.get_by_label('Username *', exact=True).input_value() == 'taken-user'
    page.get_by_role('button', name='Use available-user', exact=True).click()
    assert page.get_by_label('Username *', exact=True).input_value() == 'available-user'
    page.get_by_role('button', name='Create account', exact=True).click()
    page.get_by_text('Your account was created and is awaiting administrator confirmation.', exact=True).wait_for()
    assert submissions[2] == submissions[3]
    assert not page.locator('#registrationForm').is_visible()
    assert page.locator('#registrationCredentials input').count() == 0
    assert page.evaluate('registrationToken') == ''
    assert page.evaluate('localStorage.length') == 0
    # Expiration is visible before the deadline and automatic even without submitting the form.
    page.clock.install()
    page.reload()
    page.locator('#startRegistration').click()
    page.locator('#registrationForm').wait_for(state='visible')
    assert 'Registration time remaining: ' in page.locator('#registrationTimeRemaining').inner_text()
    page.clock.fast_forward(301000)
    page.locator('#registrationExpiredNotice').wait_for(state='visible')
    assert 'Registration token expired' in page.locator('#registrationExpiredNotice').inner_text()
    assert 'app=A' in page.url and 'redirectURI=' in page.url
    # A server-side expiration also returns to login before the local timer reaches zero.
    page.locator('#registrationLink').click()
    page.locator('#startRegistration').click()
    page.locator('#registrationForm').wait_for(state='visible')
    force_expired = True
    page.evaluate("registrationAPI('registerAccount', {}).catch(() => {})")
    page.locator('#registrationExpiredNotice').wait_for(state='visible')
    assert not state['errors'], state['errors']
    context.close()


def pending_approvals(browser):
    """Confirm only selected pending accounts and keep hostile display names inert."""
    context = browser.new_context()
    state = install_routes(context, 'admin')
    rows = [dict(accountUUID='pending-' + str(index), displayName='<img src=x onerror=alert(1)> ' + str(index), creation=1)
            for index in range(2)]
    approved = []

    def accounts(route):
        """Return only pending fixture rows and record exact approval targets."""
        endpoint = urlparse(route.request.url).path.rsplit('/', 1)[-1]
        if endpoint == 'searchAccounts':
            from urllib.parse import unquote
            arguments = json.loads(unquote(urlparse(route.request.url).query))
            assert arguments['unconfirmedOnly'] is True
            route.fulfill(json={'draw': arguments['draw'], 'recordsTotal': len(rows), 'recordsFiltered': len(rows), 'data': rows})
        elif endpoint == 'confirmAccount':
            account = route.request.post_data_json['accountUUID']
            approved.append(account)
            rows[:] = [row for row in rows if row['accountUUID'] != account]
            route.fulfill(json={})
        else:
            route.fallback()

    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.route('**/api/v1/*', accounts)
    page.goto('http://portal.test/unconfirmed-accounts')
    page.locator('#unconfirmedAccountsTable tbody .pending-selection').first.wait_for()
    assert page.locator('#unconfirmedAccountsTable tbody img').count() == 0
    page.locator('#selectPendingAccounts').check()
    page.get_by_role('button', name='Confirm selected accounts').click()
    page.get_by_text('2 accounts confirmed.', exact=True).wait_for()
    assert approved == ['pending-0', 'pending-1']
    assert not page.locator('#selectPendingAccounts').is_disabled()
    assert not state['errors'], state['errors']
    context.close()


def application_defaults(browser):
    """Persist enrollment and a role selected from the application's own role list."""
    context = browser.new_context()
    state = install_routes(context, 'admin')
    application = api_response('getApplicationInfo', {'appName': 'Workspace'})
    application['details']['registrationRoles'] = ['MEMBER', 'READER']
    application['applicationAttributes'].update(enrollOnRegistration=True, defaultRegistrationRole='MEMBER')
    state['responses']['getApplicationInfo'] = application
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/applications')
    page.locator('#applicationsTable tbody tr').filter(has_text='Workspace').get_by_role('button', name='Edit:').click()
    page.locator('#modalEditApplication').wait_for(state='visible')
    page.wait_for_timeout(400)
    assert page.locator('#enrollOnRegistration').is_checked()
    assert page.locator('#defaultRegistrationRole').input_value() == 'MEMBER'
    page.locator('#defaultRegistrationRole').select_option('READER')
    page.get_by_role('button', name='Update Application Details', exact=True).click()
    page.wait_for_timeout(100)
    write = next(write for write in state['writes'] if write['endpoint'] == 'updateApplicationDetails')
    assert write['data']['applicationAttributes']['enrollOnRegistration'] is True
    assert write['data']['applicationAttributes']['defaultRegistrationRole'] == 'READER'
    assert not state['errors'], state['errors']
    context.close()


def main():
    """Run browser regressions without a daemon or external network requests."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path='/usr/bin/google-chrome', headless=True, args=['--no-sandbox'])
        public_registration(browser)
        pending_approvals(browser)
        application_defaults(browser)
        browser.close()
    print('PASS: registration worker, fields, passwords, delayed conflict/retry, pending approvals and application defaults')


if __name__ == '__main__':
    main()
