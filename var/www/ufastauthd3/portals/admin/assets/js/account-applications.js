/** @brief Manage application access without mixing data from different accounts. */
const accountApplicationsUI = (() => {
    const root = document.getElementById('applications');
    const picker = root.querySelector('#applicationsLeft');
    const detail = root.querySelector('#accountApplicationDetail');
    const search = root.querySelector('#accountApplicationsSearch');
    const expandedApplications = new Set();
    let accountUUID = '';
    let applications = [];
    let selectedName = null;
    let readVersion = 0;
    let loading = false;
    let mutation = null;

    /** @brief Announce saved changes to assistive technology. */
    function announce(message) {
        root.querySelector('#accountApplicationsFeedback').textContent = message;
    }

    /** @brief Format readable counts for both singular and plural values. */
    function describeCount(count, label) {
        return `${count} ${label}${count === 1 ? '' : 's'}`;
    }

    /** @brief Disable unavailable actions and prevent duplicate writes during requests. */
    function syncControls() {
        const busy = loading || mutation !== null;
        root.setAttribute('aria-busy', String(busy));
        root.querySelectorAll('button, select').forEach(control => {
            control.disabled = busy || control.dataset.unavailable === 'true';
        });
        root.querySelector('#accountApplicationAddButton').disabled = busy || !picker.value;
        detail.querySelectorAll('form').forEach(form => {
            form.querySelector('button').disabled = busy || !form.querySelector('select').value;
        });
    }

    /** @brief Populate a labeled select using text nodes for all server-provided values. */
    function fillPicker(select, items, placeholder, emptyMessage, key) {
        select.replaceChildren(new Option(items.length ? placeholder : emptyMessage, ''));
        items.forEach(item => {
            const name = item[key];
            const option = new Option(item.description ? `${name} — ${item.description}` : name, name);
            select.add(option);
        });
        select.dataset.unavailable = String(items.length === 0);
    }

    /** @brief Find assigned applications by name or description, ignoring case. */
    function filteredApplications() {
        const query = search.value.trim().toLocaleLowerCase();
        return applications.filter(application =>
            `${application.name} ${application.description || ''}`.toLocaleLowerCase().includes(query));
    }

    /** @brief Render the searchable application list and its current selection. */
    function renderList() {
        const list = root.querySelector('#accountApplicationsList');
        const matches = filteredApplications();
        list.replaceChildren();
        root.querySelector('#accountApplicationsCount').textContent = applications.length;
        root.querySelector('#accountApplicationsNoMatches').hidden = matches.length !== 0;
        if (!matches.some(application => application.name === selectedName)) {
            selectedName = matches.length ? matches[0].name : null;
        }
        matches.forEach(application => {
            const item = root.querySelector('#accountApplicationListItemTemplate').content.cloneNode(true);
            const button = item.querySelector('button');
            button.setAttribute('aria-current', String(application.name === selectedName));
            button.setAttribute('aria-controls', 'accountApplicationDetail');
            item.querySelector('.account-application-item-name').textContent = application.name;
            item.querySelector('.account-application-item-name').prepend(applicationBrandingUI.createIcon(application.icon), ' ');
            item.querySelector('.account-application-item-description').textContent = application.description || '';
            item.querySelector('.account-application-item-summary').textContent =
                `${describeCount((application.usedRoles || []).length, 'role')} · ${describeCount((application.usableScopes || []).length, 'effective permission')}`;
            button.addEventListener('click', () => {
                selectedName = application.name;
                renderList();
                renderDetail();
                list.querySelector('[aria-current="true"]').focus();
            });
            list.append(item);
        });
    }

    /** @brief Render permission rows, with explicit actions or their effective source. */
    function renderPermissions(list, items, emptyMessage, remove, directIds) {
        list.replaceChildren();
        if (!items.length) {
            const empty = document.createElement('li');
            empty.className = 'text-body-secondary';
            empty.textContent = emptyMessage;
            list.append(empty);
            return;
        }
        items.forEach(item => {
            const row = document.createElement('li');
            const copy = document.createElement('div');
            copy.className = 'account-application-permission-copy';
            const name = document.createElement('strong');
            name.textContent = item.id;
            copy.append(name);
            if (item.description) {
                const description = document.createElement('span');
                description.textContent = item.description;
                copy.append(description);
            }
            row.append(copy);
            if (remove) {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn btn-sm btn-outline-danger';
                button.textContent = 'Remove';
                button.setAttribute('aria-label', `Remove ${item.id}`);
                button.addEventListener('click', () => remove(item.id));
                row.append(button);
            } else {
                const badge = document.createElement('span');
                badge.className = 'badge text-bg-secondary';
                badge.textContent = directIds.has(item.id) ? 'Direct' : 'Inherited';
                row.append(badge);
            }
            list.append(row);
        });
    }

    /** @brief Write through the existing API, retain selection, and ignore stale callbacks. */
    function save(endpoint, method, values, message, preferredName, focusId) {
        if (loading || mutation || accountUUID !== currentAccountUUID) {
            return;
        }
        const operation = { accountUUID };
        mutation = operation;
        syncControls();
        $.ajax({
            url: `/api/v1/${endpoint}`,
            type: method,
            contentType: 'application/json',
            data: JSON.stringify({ accountUUID, ...values }),
            success: function () {
                if (mutation !== operation || operation.accountUUID !== currentAccountUUID) {
                    return;
                }
                mutation = null;
                announce(message);
                showTextToastSuccess(message);
                load(preferredName, focusId);
                // Refresh badges in the account directory without resetting its current page.
                if ($.fn.dataTable && $.fn.dataTable.isDataTable('#accountsTable')) {
                    $('#accountsTable').DataTable().ajax.reload(null, false);
                }
            },
            error: function (xhr, status, error) {
                if (mutation !== operation || operation.accountUUID !== currentAccountUUID) {
                    return;
                }
                mutation = null;
                syncControls();
                commonFunctionError(xhr, status, error);
            }
        });
    }

    /** @brief Connect a grant form to its existing role or scope API contract. */
    function configureGrant(application, kind, items) {
        const form = detail.querySelector(`[data-kind="${kind}"]`);
        const select = form.querySelector('select');
        const isRole = kind === 'role';
        fillPicker(select, items, isRole ? 'Choose a role…' : 'Choose a permission…',
            isRole ? 'No roles available to assign' : 'No permissions available to grant', 'id');
        select.addEventListener('change', syncControls);
        form.addEventListener('submit', event => {
            event.preventDefault();
            if (!select.value) {
                select.focus();
                return;
            }
            save(isRole ? 'addApplicationRoleToAccount' : 'addApplicationScopeToAccount', 'POST',
                { appName: application.name, [isRole ? 'roleName' : 'scopeId']: select.value },
                isRole ? 'Role assigned.' : 'Permission granted.', application.name, select.id);
        });
    }

    /** @brief Show one application's roles, direct scopes, and combined effective access. */
    function renderDetail() {
        const application = applications.find(item => item.name === selectedName);
        detail.replaceChildren();
        detail.hidden = !application;
        if (!application) {
            return;
        }
        detail.append(root.querySelector('#accountApplicationDetailTemplate').content.cloneNode(true));
        detail.querySelector('#accountApplicationName').textContent = application.name;
        detail.querySelector('.account-application-icon').replaceChildren(applicationBrandingUI.createIcon(application.icon));
        detail.querySelector('#accountApplicationDescription').textContent = application.description || '';
        const roles = application.usedRoles || [];
        const directScopes = application.directScopes || [];
        const usableScopes = application.usableScopes || [];
        const counts = { roles: roles.length, direct: directScopes.length, effective: usableScopes.length };
        detail.querySelectorAll('[data-count]').forEach(element => {
            element.textContent = counts[element.dataset.count];
        });
        const labels = { roles: 'role', direct: 'direct permission', effective: 'effective permission' };
        detail.querySelectorAll('[data-label]').forEach(element => {
            const key = element.dataset.label;
            element.textContent = labels[key] + (counts[key] === 1 ? '' : 's');
        });
        configureGrant(application, 'role', application.availableRoles || []);
        configureGrant(application, 'scope', application.directScopesLeft || []);
        renderPermissions(detail.querySelector('[data-list="roles"]'), roles, 'No roles assigned yet.', roleName => {
            save('removeApplicationRoleFromAccount', 'DELETE', { appName: application.name, roleName },
                'Role removed.', application.name, 'accountApplicationRole');
        });
        renderPermissions(detail.querySelector('[data-list="direct"]'), directScopes,
            'No direct permissions. This account may still receive permissions through roles.', scopeId => {
                save('removeApplicationScopeFromAccount', 'DELETE', { appName: application.name, scopeId },
                    'Direct permission removed.', application.name, 'accountApplicationScope');
            });
        renderPermissions(detail.querySelector('[data-list="effective"]'), usableScopes,
            'No effective permissions for this application.', null, new Set(directScopes.map(scope => scope.id)));

        const effective = detail.querySelector('.account-application-effective');
        effective.open = expandedApplications.has(application.name);
        effective.addEventListener('toggle', () => {
            if (effective.open) {
                expandedApplications.add(application.name);
            } else {
                expandedApplications.delete(application.name);
            }
        });

        // Keep destructive confirmation inside the account modal to preserve its focus trap.
        const confirmation = detail.querySelector('.account-application-remove');
        const removeButton = detail.querySelector('[data-action="remove-application"]');
        removeButton.addEventListener('click', () => {
            confirmation.hidden = false;
            detail.querySelector('[data-action="cancel-remove"]').focus();
        });
        detail.querySelector('[data-action="cancel-remove"]').addEventListener('click', () => {
            confirmation.hidden = true;
            removeButton.focus();
        });
        detail.querySelector('[data-action="confirm-remove"]').addEventListener('click', () => {
            save('removeAccountFromApplication', 'DELETE', { appName: application.name },
                'Application access removed.', null, 'applicationsLeft');
        });
        syncControls();
    }

    /** @brief Load current access, preserving the selected application on same-account updates. */
    function load(preferredName, focusId) {
        const uuid = currentAccountUUID;
        const version = ++readVersion;
        const accountChanged = accountUUID !== uuid;
        if (accountChanged) {
            accountUUID = uuid;
            selectedName = null;
            applications = [];
            expandedApplications.clear();
            mutation = null;
            search.value = '';
            announce('');
            picker.replaceChildren(new Option('Loading applications…', ''));
        }
        if (preferredName !== undefined) {
            selectedName = preferredName;
        }
        loading = true;
        root.querySelector('#accountApplicationsError').hidden = true;
        root.querySelector('#accountApplicationsEmpty').hidden = true;
        root.querySelector('#accountApplicationsLoading').hidden = false;
        if (accountChanged) {
            root.querySelector('#accountApplicationsWorkspace').hidden = true;
        }
        syncControls();
        $.ajax({
            url: '/api/v1/getAccountApplications',
            type: 'GET',
            contentType: 'application/json',
            data: JSON.stringify({ accountUUID: uuid }),
            success: function (response) {
                // A late response must never replace the newly selected account's access.
                if (version !== readVersion || uuid !== currentAccountUUID) {
                    return;
                }
                applications = response.applications || [];
                loading = false;
                fillPicker(picker, response.applicationsLeft || [], 'Choose an application…',
                    'No applications available to add', 'name');
                root.querySelector('#accountApplicationAddHint').textContent = (response.applicationsLeft || []).length
                    ? 'Add an application, then assign the roles or permissions this account needs.'
                    : (applications.length ? 'This account already has access to every available application.'
                        : 'Create an application in the Applications directory to get started.');
                root.querySelector('#accountApplicationsLoading').hidden = true;
                root.querySelector('#accountApplicationsEmpty').hidden = applications.length !== 0;
                root.querySelector('#accountApplicationsWorkspace').hidden = applications.length === 0;
                // A newly added application should remain visible even with an existing search.
                if (preferredName && !filteredApplications().some(application => application.name === preferredName)) {
                    search.value = '';
                }
                renderList();
                renderDetail();
                syncControls();
                if (focusId && root.getClientRects().length) {
                    const target = root.querySelector(`#${focusId}`);
                    const fallback = detail.querySelector('#accountApplicationName') || picker;
                    (target && !target.disabled ? target : fallback).focus();
                }
            },
            error: function (xhr, status, error) {
                if (version !== readVersion || uuid !== currentAccountUUID) {
                    return;
                }
                loading = false;
                root.querySelector('#accountApplicationsLoading').hidden = true;
                root.querySelector('#accountApplicationsWorkspace').hidden = true;
                root.querySelector('#accountApplicationsError').hidden = false;
                fillPicker(picker, [], '', 'Application list unavailable', 'name');
                syncControls();
                commonFunctionError(xhr, status, error);
            }
        });
    }

    root.querySelector('#accountApplicationAddForm').addEventListener('submit', event => {
        event.preventDefault();
        if (!picker.value) {
            picker.focus();
            return;
        }
        save('addAccountToApplication', 'POST', { appName: picker.value },
            'Application access added. You can now assign roles and permissions.', picker.value, 'accountApplicationRole');
    });
    picker.addEventListener('change', syncControls);
    search.addEventListener('input', () => {
        renderList();
        renderDetail();
    });
    root.querySelector('#accountApplicationsRetry').addEventListener('click', () => load());
    return { load };
})();

/** @brief Refresh application access when the account editor opens or is refreshed. */
function populateAccountApplications() {
    accountApplicationsUI.load();
}
