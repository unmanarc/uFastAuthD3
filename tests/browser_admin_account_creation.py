"""Check required administrator account fields using real templates and isolated API fixtures."""

import base64
import shutil

from playwright.sync_api import expect, sync_playwright
from browser_interface import assert_fits, install_routes
from browser_account_images import PNG


def check_creation(browser):
    """Group and order mandatory fields while preserving validation and false booleans."""
    context = browser.new_context()
    state = install_routes(context, 'admin')
    hostile = '<img src=x onerror=window.fieldXSS=true>'
    state['responses']['listDetailFields'] = [
        dict(fieldName='USERNAME', description='Username', fieldType='TEXTLINE', isOptionalField=False, isLoginIdentifier=True,
             groupName='Personal Information', groupOrderPriority=20, orderPriority=30),
        dict(fieldName='EMAIL', description='Email', fieldType='EMAIL', isOptionalField=False,
             groupName='Contact Details', groupOrderPriority=10, orderPriority=0),
        dict(fieldName='BIO', description=hostile, fieldType='TEXTAREA', isOptionalField=False,
             groupName='Personal Information', groupOrderPriority=20, orderPriority=20),
        dict(fieldName='NOTIFY', description='Notifications', fieldType='CHECKBOX', isOptionalField=False,
             groupName='Preferences', groupOrderPriority=20, orderPriority=5),
        dict(fieldName='BIRTHDAY', description='Birthday', fieldType='DATE', isOptionalField=False,
             groupName='Personal Information', groupOrderPriority=20, orderPriority=20),
        dict(fieldName='COUNT', description='Count', fieldType='NUMBER', isOptionalField=False,
             groupName='Preferences', groupOrderPriority=20, orderPriority=0),
        dict(fieldName='PHOTO', description='Photo', fieldType='IMAGE', isOptionalField=False,
             groupName='Personal Information', groupOrderPriority=20, orderPriority=10),
        dict(fieldName='ALIAS', description='Alias', fieldType='TEXTLINE', isOptionalField=True, isLoginIdentifier=True),
        dict(fieldName='OPTIONAL', description='Optional detail', fieldType='TEXTLINE', isOptionalField=True,
             groupName='Hidden', groupOrderPriority=0)]
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/accounts')
    page.get_by_role('button', name='Create account', exact=True).click()
    modal = page.locator('#modalCreateAccount')
    button = modal.locator('#createAccountButton')
    expect(button).to_be_enabled()
    assert modal.locator('[id^="detailField_"]').count() == 8
    assert_groups(modal, ['Contact Details', 'Personal Information', 'Preferences', 'General'],
                  [['EMAIL'], ['PHOTO', 'BIO', 'BIRTHDAY', 'USERNAME'], ['COUNT', 'NOTIFY'], ['ALIAS']])
    assert modal.locator('#detailField_OPTIONAL').count() == 0
    assert modal.locator('label').filter(has_text=hostile).count() == 1
    assert modal.locator('label img').count() == 0 and not page.evaluate('window.fieldXSS === true')
    modal.locator('#newpass0').fill('AdminPassword!9')
    modal.locator('#newpass1').fill('AdminPassword!9')

    # Filling required fields in sequence must never permit an incomplete request.
    for name, value in [('USERNAME', 'new-admin-account'), ('EMAIL', 'alex@example.test'),
                        ('BIO', 'Profile details'), ('COUNT', '3'), ('BIRTHDAY', '2000-01-02')]:
        button.click()
        assert not any(write['endpoint'] == 'createAccount' for write in state['writes'])
        dismiss_notifications(page)
        modal.locator('#detailField_' + name).fill(value)
    button.click()
    assert not any(write['endpoint'] == 'createAccount' for write in state['writes']), 'Missing photo accepted'
    dismiss_notifications(page)
    modal.locator('input[type=file]').set_input_files({
        'name': 'photo.png', 'mimeType': 'image/png', 'buffer': base64.b64decode(PNG.split(',')[1])})
    page.wait_for_function('document.querySelector("#detailField_PHOTO").value.startsWith("data:image/png;base64,")')
    modal.locator('#detailField_EMAIL').fill('invalid-email')
    button.click()
    assert not any(write['endpoint'] == 'createAccount' for write in state['writes']), 'Invalid email accepted'
    modal.locator('#detailField_EMAIL').fill('alex@example.test')
    page.wait_for_function('!bootstrap.Modal.getInstance(document.querySelector("#modalCreateAccount"))._isTransitioning')
    button.click()
    expect(modal).to_be_hidden()
    values = next(write['data']['fieldValues'] for write in state['writes'] if write['endpoint'] == 'createAccount')
    assert {field['name']: field['value'] for field in values} == {
        'USERNAME': 'new-admin-account', 'EMAIL': 'alex@example.test', 'BIO': 'Profile details',
        'COUNT': '3', 'BIRTHDAY': '2000-01-02', 'NOTIFY': 'false', 'PHOTO': PNG, 'ALIAS': ''}
    assert [field['name'] for field in values] == ['EMAIL', 'PHOTO', 'BIO', 'BIRTHDAY', 'USERNAME', 'COUNT', 'NOTIFY', 'ALIAS']

    # A schema failure keeps creation disabled; reopening successfully resets values and reloads the schema.
    dismiss_notifications(page)
    state['fail_next'].add('listDetailFields')
    page.get_by_role('button', name='Create account', exact=True).click()
    expect(modal.locator('#detailFieldsLoader')).to_be_hidden()
    expect(button).to_be_disabled()
    page.evaluate('ajaxCreateAccount()')
    assert sum(write['endpoint'] == 'createAccount' for write in state['writes']) == 1
    dismiss_notifications(page)
    modal.get_by_role('button', name='Close', exact=True).last.click()
    expect(modal).to_be_hidden()
    # Reopening must reflect reordered groups and fields from the current configuration.
    for field in state['responses']['listDetailFields']:
        if field.get('groupName') == 'Personal Information':
            field['groupOrderPriority'] = -1
        if field['fieldName'] == 'NOTIFY':
            field['orderPriority'] = -1
    page.get_by_role('button', name='Create account', exact=True).click()
    expect(button).to_be_enabled()
    assert_groups(modal, ['Personal Information', 'Contact Details', 'Preferences', 'General'],
                  [['PHOTO', 'BIO', 'BIRTHDAY', 'USERNAME'], ['EMAIL'], ['NOTIFY', 'COUNT'], ['ALIAS']])
    expect(modal.locator('#detailField_USERNAME')).to_have_value('')
    expect(modal.locator('#detailField_PHOTO')).to_have_value('')
    page.set_viewport_size({'width': 390, 'height': 844})
    assert_fits(page, 'Grouped account creation on mobile')
    assert modal.locator('#detailFieldsContainer tr').evaluate_all('''rows => rows.every(row => {
        const label = row.cells[0].getBoundingClientRect();
        const control = row.cells[1].getBoundingClientRect();
        return label.bottom <= control.top + 1;
    })'''), 'Mobile field labels did not stack above their controls'
    assert not state['errors'], state['errors']
    context.close()


def assert_groups(modal, names, fields):
    """Check visible group and field order, including interleaved API entries and tied priorities."""
    groups = modal.locator('#detailFieldsContainer fieldset')
    assert groups.locator('legend').all_text_contents() == names
    assert [group.locator('[id^="detailField_"]').evaluate_all(
        'inputs => inputs.map(input => input.id.replace("detailField_", ""))') for group in groups.all()] == fields


def dismiss_notifications(page):
    """Dismiss persistent validation feedback before interacting with the modal footer again."""
    for notification in page.locator('.toast').all():
        notification.get_by_role('button', name='Dismiss notification').click()
        expect(notification).to_be_hidden()


def main():
    """Run account creation checks without a live service or database."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=shutil.which('google-chrome') or shutil.which('chromium'),
            headless=True, args=['--no-sandbox'])
        try:
            check_creation(browser)
        finally:
            browser.close()
    print('PASS: grouped and ordered admin account fields, validation, images, schema reloads and mobile layout')


if __name__ == '__main__':
    main()
