"""Exercise authenticated profile photos and image policy controls in actual portal pages."""

import argparse
import base64
import shutil

from playwright.sync_api import sync_playwright
from browser_interface import api_response, assert_fits, install_routes

PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGNkYPjPwMDAxMDAwMDAAAALHwEDmIWXfgAAAABJRU5ErkJggg=='
FIELD = {'name': 'PROFILE_IMAGE', 'description': 'Profile photo', 'type': 'IMAGE', 'value': PNG, 'groupName': 'Personal Information', 'groupOrderPriority': 0,
         'extendedAttribs': {'security': {'canUserEdit': True, 'canUserView': True},
                            'image': {'maxBytes': 2097152, 'maxWidth': 4096, 'maxHeight': 4096,
                                      'mimeTypes': ['image/jpeg', 'image/png', 'image/gif']}}}


def check_photos(browser, portal):
    """Verify previews, unchanged saves, removal, discard and local-only rendering in both portals."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000})
    state = install_routes(context, portal)
    state['responses']['getProfileImage'] = {'image': PNG}
    state['responses']['getAccountDetailFieldsValues'] = api_response('getAccountDetailFieldsValues', {}) + [FIELD]
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(error.stack))
    page.goto('http://portal.test/' + ('profile' if portal == 'user' else 'accounts'))
    page.wait_for_load_state('networkidle')
    page.wait_for_function('document.querySelector("#accountAvatar").classList.contains("has-account-image")')
    if portal == 'admin':
        page.evaluate("currentAccountUUID = 'account-0'; populateAccountDetails(); bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditAccount')).show()")
    else:
        page.wait_for_function('document.querySelector(".profile-identity-avatar").classList.contains("has-account-image")')
        assert page.locator('.profile-identity-avatar').bounding_box()['width'] == 144
    control = page.locator('.account-image-control')
    control.wait_for()
    picker = control.locator('input[type=file]')
    value = page.locator('[data-image-field]')
    assert value.input_value() == PNG
    picker.set_input_files({'name': 'photo.png', 'mimeType': 'image/png', 'buffer': base64.b64decode(PNG.split(',')[1])})
    page.wait_for_function('!document.querySelector("[data-image-field]").dataset.imageLoading')
    assert value.input_value() == PNG
    assert page.locator('#modifyButtons').is_visible()
    # Reading a file input must never replace the serialized image with a fake filesystem path.
    page.get_by_role('button', name='Update Account Details', exact=True).click()
    page.wait_for_function('getComputedStyle(document.querySelector("#modifyButtons")).display === "none"')
    write = next(item for item in reversed(state['writes']) if item['endpoint'] == 'updateAccountDetailFieldsValues')
    assert next(field for field in write['data']['fieldValues'] if field['name'] == 'PROFILE_IMAGE')['value'] == PNG
    control.get_by_role('button', name='Remove photo').click()
    assert value.input_value() == ''
    page.get_by_role('button', name='Discard Changes', exact=True).click()
    page.wait_for_function('(value) => document.querySelector("[data-image-field]")?.value === value', arg=PNG)
    control.get_by_role('button', name='Remove photo').click()
    page.get_by_role('button', name='Update Account Details', exact=True).click()
    page.wait_for_function('getComputedStyle(document.querySelector("#modifyButtons")).display === "none"')
    write = next(item for item in reversed(state['writes']) if item['endpoint'] == 'updateAccountDetailFieldsValues')
    assert not next(field for field in write['data']['fieldValues'] if field['name'] == 'PROFILE_IMAGE').get('value')
    picker.set_input_files({'name': 'evil.svg', 'mimeType': 'image/svg+xml', 'buffer': b'<svg onload="alert(1)"/>'})
    page.wait_for_function('!document.querySelector("[data-image-field]").dataset.imageLoading')
    assert value.input_value() == PNG, 'Rejected file destroyed the previous value'
    assert page.evaluate("accountImages.isImage('https://example.test/photo.png')") is False
    assert page.evaluate("accountImages.isImage('data:image/svg+xml;base64,PHN2Zz4=')") is False
    assert not state['errors'], ('photo workflow', portal, state['errors'])
    if portal == 'user':
        page.set_viewport_size({'width': 390, 'height': 844})
        assert_fits(page, 'Profile photo mobile')
    if portal == 'admin':
        page.locator('#modalEditAccount .btn-close').click()
        page.wait_for_function('!document.querySelector("#modalEditAccount").classList.contains("show")')
        page.wait_for_function('!document.querySelector(".toast.showing")')
        page.goto('http://portal.test/account-fields')
        page.get_by_role('button', name='Create field', exact=True).first.click()
        modal = page.locator('#modalCreateAccountField')
        modal.locator('#fieldType').select_option('IMAGE')
        for key in ['includeInToken', 'isUnique', 'isLoginIdentifier']:
            assert modal.locator('#' + key).is_disabled()
            assert not modal.locator('#' + key).is_checked()
        modal.locator('#fieldName').fill('BADGE_IMAGE')
        modal.locator('#imageMaxKB').fill('512')
        modal.locator('#imageMaxWidth').fill('1024')
        modal.locator('#imageMimeTypes').select_option(['image/jpeg'])
        page.wait_for_function('!bootstrap.Modal.getInstance(document.querySelector("#modalCreateAccountField"))._isTransitioning')
        page.evaluate('ajaxCreateAccountField(false)')
        page.wait_for_function('!document.querySelector("#modalCreateAccountField").classList.contains("show")')
        write = next(item for item in reversed(state['writes']) if item['endpoint'] == 'createAccountDetailField')
        assert write['data']['extendedAttributes']['image'] == {
            'maxBytes': 524288, 'maxWidth': 1024, 'maxHeight': 4096, 'mimeTypes': ['image/jpeg']}
    assert not state['errors'], (portal, state['errors'])
    context.close()


def main():
    """Run isolated browser fixtures; no live service or account is needed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chrome', default=shutil.which('google-chrome') or shutil.which('chromium'))
    args = parser.parse_args()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chrome, headless=True, args=['--no-sandbox'])
        try:
            for portal in ['user', 'admin']:
                check_photos(browser, portal)
            context = browser.new_context()
            state = install_routes(context, 'login')
            page = context.new_page()
            page.goto('http://portal.test/?' + '%7B%22app%22%3A%22Workspace%22%7D')
            page.wait_for_load_state('networkidle')
            assert 'getProfileImage' not in state['reads'], 'Login fetched a profile image'
            context.close()
        finally:
            browser.close()
    print('PASS: profile photo previews, saves, removal, discard, MIME rejection, policy editor, mobile layout and login isolation')


if __name__ == '__main__':
    main()
