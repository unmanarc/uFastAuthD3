"""Exercise field grouping in the real admin and user templates with isolated API fixtures."""

import shutil
from copy import deepcopy

from playwright.sync_api import sync_playwright
from browser_interface import api_response, assert_fits, install_routes


FIELDS = [
    {'name': 'FIRST_NAME', 'description': 'First name', 'type': 'TEXTLINE', 'value': 'Alex',
     'groupName': 'Personal Information', 'groupOrderPriority': 10,
     'extendedAttribs': {'security': {'canUserEdit': True}}},
    {'name': 'CONTACT', 'description': 'Contact email', 'type': 'EMAIL', 'value': 'alex@example.test',
     'groupName': 'Contact Details', 'groupOrderPriority': 0,
     'extendedAttribs': {'security': {'canUserEdit': True}}},
    {'name': 'LAST_NAME', 'description': 'Last name', 'type': 'TEXTLINE', 'value': 'Morgan',
     'groupName': 'Personal Information', 'groupOrderPriority': 10,
     'extendedAttribs': {'security': {'canUserEdit': True}}},
    {'name': 'NOTIFY', 'description': 'Notifications', 'type': 'CHECKBOX', 'value': 'false', 'groupName': 'Preferences', 'groupOrderPriority': 20,
     'extendedAttribs': {'security': {'canUserEdit': True}}},
]


def check_editors(browser, portal):
    """Keep nonadjacent fields together and serialize every field exactly once across groups."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000})
    state = install_routes(context, portal)
    state['responses']['getAccountDetailFieldsValues'] = deepcopy(FIELDS)
    state['responses']['getAccountDetailFieldsValues'][1]['description'] = 'ContactEmailForAccountNotifications' * 4
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.goto('http://portal.test/' + ('accounts' if portal == 'admin' else 'profile'))
    if portal == 'admin':
        page.evaluate("""currentAccountUUID = 'account-0'; populateAccountDetails();
            bootstrap.Modal.getOrCreateInstance(document.querySelector('#modalEditAccount')).show();""")
    page.locator('#detailsTable input').first.wait_for()
    if portal == 'admin':
        assert page.locator('#detailsTable').evaluate('(element) => element.parentElement.id === "details"')
        assert page.get_by_text('Account Details Fields', exact=True).count() == 0
    boxes = page.locator('#detailsTable fieldset')
    assert boxes.locator('legend').all_text_contents() == ['Contact Details', 'Personal Information', 'Preferences']
    assert boxes.nth(1).locator('input').count() == 2, 'Nonadjacent fields split into duplicate groups'
    assert boxes.nth(2).locator('input').input_value() == 'on'
    assert_aligned_fields(page, portal + ' desktop')
    first_name = page.locator('[id="' + 'FIRST_NAME'.encode().hex() + '"]')
    first_name.fill('Jordan')
    page.locator('[id="' + 'NOTIFY'.encode().hex() + '"]').check()
    page.get_by_role('button', name='Update Account Details', exact=True).click()
    page.wait_for_function('getComputedStyle(document.querySelector("#modifyButtons")).display === "none"')
    write = next(item for item in reversed(state['writes']) if item['endpoint'] == 'updateAccountDetailFieldsValues')
    values = write['data']['fieldValues']
    assert len(values) == 4, 'Group containers duplicated fields during save'
    assert {item['name']: item.get('value') for item in values} == {
        'FIRST_NAME': 'Jordan', 'LAST_NAME': 'Morgan', 'CONTACT': 'alex@example.test', 'NOTIFY': 'true'}
    # Changing persisted group priorities must reorder the next editor load without changing field order.
    for field in state['responses']['getAccountDetailFieldsValues']:
        field['groupOrderPriority'] = -1 if field.get('groupName') == 'Personal Information' else 20
    state['responses']['getAccountDetailFieldsValues'].append({
        'name': 'NOTES', 'description': 'Additional notes', 'type': 'TEXTAREA', 'value': 'Profile notes',
        'groupName': 'Contact Details', 'groupOrderPriority': 20,
        'extendedAttribs': {'security': {'canUserEdit': True}}})
    page.evaluate('realoadAccountDetails()')
    page.wait_for_function('document.querySelector("#detailsTable legend")?.textContent === "Personal Information"')
    assert page.locator('#detailsTable fieldset').first.locator('input').count() == 2
    page.locator('#detailsTable textarea').wait_for()
    assert_aligned_fields(page, portal + ' desktop with text area')
    page.set_viewport_size({'width': 390, 'height': 844})
    assert_fits(page, portal + ' grouped editor')
    assert_aligned_fields(page, portal + ' mobile')
    assert page.locator('#detailsTable tr').evaluate_all('''rows => rows.every(row => {
        const label = row.cells[0].getBoundingClientRect();
        const control = row.cells[1].getBoundingClientRect();
        return label.bottom <= control.top + 1;
    })'''), portal + ': mobile labels did not stack above controls'
    assert not state['errors'], state['errors']
    context.close()


def assert_aligned_fields(page, name):
    """Compare rendered input geometry across groups, including wrapping labels and text areas."""
    controls = page.locator('#detailsTable .form-control').evaluate_all('''fields => fields.map(field => {
        const rect = field.getBoundingClientRect();
        const cell = field.closest('td').getBoundingClientRect();
        return {x: rect.x, width: rect.width, height: rect.height, type: field.type,
                fits: rect.left >= cell.left - 1 && rect.right <= cell.right + 1};
    })''')
    assert len(controls) >= 3
    assert max(field['x'] for field in controls) - min(field['x'] for field in controls) <= 1, name + ': input columns are misaligned'
    assert max(field['width'] for field in controls) - min(field['width'] for field in controls) <= 1, name + ': input widths differ between groups'
    single_lines = [field['height'] for field in controls if field['type'] != 'textarea']
    assert max(single_lines) - min(single_lines) <= 1, name + ': single-line heights differ'
    assert all(field['fits'] for field in controls), name + ': a control overflowed its cell'


def check_configuration(browser):
    """Create, rename, remove and assign groups through the actual controls, preserving other attributes."""
    context = browser.new_context(viewport={'width': 1440, 'height': 1000})
    state = install_routes(context, 'admin')
    page = context.new_page()
    page.on('pageerror', lambda error: state['errors'].append(str(error)))
    page.on('dialog', lambda dialog: dialog.accept())
    page.goto('http://portal.test/account-fields')
    page.get_by_role('button', name='Manage groups', exact=True).click()
    page.wait_for_load_state('networkidle')
    sections = page.locator('#accountFieldDirectory > section')
    assert sections.count() == 2
    assert sections.locator('h2').all_text_contents() == ['Personal Information', 'Contact Details']
    assert sections.nth(0).locator('tbody tr').count() == 3
    assert sections.nth(1).locator('tbody tr').count() == 1
    assert sections.get_by_role('button', name='Create field', exact=True).count() == 2
    modal = page.locator('#modalAccountFieldGroups')
    modal.get_by_text('Rename', exact=True).first.wait_for()
    name = 'Personal <img src=x onerror=window.groupXSS=true> 信息'
    state['responses']['listAccountDetailFieldGroups'] = [{'groupName': name, 'orderPriority': 0}, {'groupName': 'Contact Details', 'orderPriority': 1}]
    modal.locator('#newFieldGroupName').fill(name)
    modal.get_by_role('button', name='Create group', exact=True).click()
    page.wait_for_function('document.querySelector("#newFieldGroupName").value === ""')
    assert state['writes'][-1] == {'endpoint': 'createAccountDetailFieldGroup', 'data': {'groupName': name}}
    page.wait_for_function('(name) => document.querySelector("#accountFieldGroupsList input").value === name', arg=name)
    assert modal.locator('img').count() == 0 and not page.evaluate('window.groupXSS === true')
    state['responses']['listAccountDetailFieldGroups'] = [{'groupName': 'Profile', 'orderPriority': 0}, {'groupName': 'Contact Details', 'orderPriority': 1}]
    row = modal.locator('#accountFieldGroupsList form').first
    row.locator('input').fill('Profile')
    row.get_by_role('button', name='Rename', exact=True).click()
    page.wait_for_load_state('networkidle')
    page.wait_for_function('document.querySelector("#accountFieldGroupsList input").getAttribute("aria-label") === "Group name: Profile"')
    assert state['writes'][-1] == {'endpoint': 'renameAccountDetailFieldGroup', 'data': {'groupName': name, 'newName': 'Profile'}}
    assert row.get_by_role('button', name='Move up: Profile', exact=True).is_disabled()
    state['responses']['listAccountDetailFieldGroups'] = [
        {'groupName': 'Contact Details', 'orderPriority': 0}, {'groupName': 'Profile', 'orderPriority': 1}]
    row.get_by_role('button', name='Move down: Profile', exact=True).click()
    page.wait_for_function('document.querySelector("#accountFieldGroupsList input").value === "Contact Details"')
    assert state['writes'][-1] == {'endpoint': 'moveAccountDetailFieldGroup', 'data': {'groupName': 'Profile', 'direction': 'down'}}
    last_row = modal.locator('#accountFieldGroupsList form').last
    assert last_row.get_by_role('button', name='Move down: Profile', exact=True).is_disabled()
    state['responses']['listAccountDetailFieldGroups'] = [
        {'groupName': 'Profile', 'orderPriority': 0}, {'groupName': 'Contact Details', 'orderPriority': 1}]
    last_row.get_by_role('button', name='Move up: Profile', exact=True).click()
    page.wait_for_function('document.querySelector("#accountFieldGroupsList input").value === "Profile"')
    assert state['writes'][-1] == {'endpoint': 'moveAccountDetailFieldGroup', 'data': {'groupName': 'Profile', 'direction': 'up'}}
    state['responses']['listAccountDetailFieldGroups'] = [{'groupName': 'Contact Details', 'orderPriority': 1}]
    row.get_by_role('button', name='Delete', exact=True).click()
    page.wait_for_function('document.querySelectorAll("#accountFieldGroupsList form").length === 1')
    assert state['writes'][-1] == {'endpoint': 'removeAccountDetailFieldGroup', 'data': {'groupName': 'Profile'}}, state['writes']
    modal.locator('.btn-close').click()
    page.wait_for_function('!document.querySelector("#modalAccountFieldGroups").classList.contains("show")')

    page.get_by_role('button', name='Create field', exact=True).first.click()
    editor = page.locator('#modalCreateAccountField')
    page.wait_for_function('!document.querySelector("#fieldGroupName").disabled && document.querySelector("#fieldGroupName").value === "Contact Details"')
    assert editor.locator('#fieldGroupName').input_value() == 'Contact Details'
    assert editor.locator('#fieldGroupName option[value=""]').count() == 0
    editor.locator('#fieldName').fill('GROUPED_FIELD')
    editor.get_by_role('button', name='Create Field', exact=True).click()
    page.wait_for_function('!document.querySelector("#modalCreateAccountField").classList.contains("show")')
    saved = next(item for item in reversed(state['writes']) if item['endpoint'] == 'createAccountDetailField')
    assert saved['data']['groupName'] == 'Contact Details'

    definition = api_response('getAccountDetailField', {'fieldName': 'NICKNAME'})
    definition['groupName'] = 'Contact Details'
    state['responses']['getAccountDetailField'] = definition
    page.evaluate("editAccoundField(btoa('NICKNAME'))")
    page.wait_for_function('document.querySelector("#fieldGroupName").value === "Contact Details" && !document.querySelector("#fieldGroupName").disabled')
    assert editor.locator('#fieldGroupName option[value=""]').count() == 0
    before = len(state['writes'])
    page.evaluate("document.querySelector('#fieldGroupName').value = ''; ajaxCreateAccountField(true)")
    assert len(state['writes']) == before, 'Client allowed saving a field without a group'
    editor.locator('#fieldGroupName').select_option('Contact Details')
    page.evaluate('ajaxCreateAccountField(true)')
    page.wait_for_function('!document.querySelector("#modalCreateAccountField").classList.contains("show")')
    saved = next(item for item in reversed(state['writes']) if item['endpoint'] == 'updateAccountDetailField')
    assert saved['data']['groupName'] == 'Contact Details'
    assert saved['data']['extendedAttributes']['visibility'] == definition['extendedAttributes']['visibility']
    page.wait_for_load_state('networkidle')
    state['fail_next'].add('listAccountDetailFieldGroups')
    page.get_by_role('button', name='Create field', exact=True).first.click()
    page.wait_for_load_state('networkidle')
    assert editor.locator('#modalCreateAccountFieldSubmit').is_disabled(), 'Failed group read allowed saving stale assignments'
    assert not state['errors'], state['errors']
    context.close()


def main():
    """Run isolated browser checks without modifying the installed database."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=shutil.which('google-chrome') or shutil.which('chromium'),
                                             headless=True, args=['--no-sandbox'])
        try:
            for portal in ['user', 'admin']:
                check_editors(browser, portal)
            check_configuration(browser)
        finally:
            browser.close()
    print('PASS: relational group assignment, up/down controls, persisted group ordering, safe names, saves and mobile layout')


if __name__ == '__main__':
    main()
