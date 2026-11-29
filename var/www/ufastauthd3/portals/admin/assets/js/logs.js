/** @file Read-only administration logs with bounded search, details and page export. */
(function () {
    'use strict';

    const root = document.getElementById('admin-logs');
    const form = document.getElementById('log-filters');
    const rows = document.getElementById('log-rows');
    const error = document.getElementById('log-error');
    const updated = document.getElementById('log-updated');
    const refresh = document.getElementById('log-refresh');
    const exportButton = document.getElementById('log-export');
    const previous = document.getElementById('log-previous');
    const next = document.getElementById('log-next');
    const number = new Intl.NumberFormat();
    const categories = {accounts: 'Accounts', credentials: 'Credentials', slots: 'Authentication slots',
        schemes: 'Authentication schemes', fields: 'Account fields', applications: 'Applications',
        roles: 'Application roles', activities: 'Application activities', scopes: 'Application scopes',
        sessions: 'Sessions', authentication: 'Credential checks'};
    const statuses = {all: 'All statuses', open: 'Open', active: 'Active', idle: 'Idle', closed: 'Closed',
        expired: 'Expired', ended: 'Closed or expired', success: 'Authenticated', failed: 'Failed',
        expired_credential: 'Expired credential', change_required: 'Credential change required'};
    const actionLabels = ['Create', 'Update', 'Delete', 'Lock', 'Unlock', 'Expire', 'Renew', 'Failed',
        'Confirm', 'Force credential change', 'Cancel forced credential change', 'Disable', 'Automatic lock',
        'Login', 'Logout', 'Assign account', 'Revoke account', 'Revoke role', 'Assign role', 'Assign scheme',
        'Revoke scheme', 'Set default activity', 'Enable'];
    const actionCodes = ['CREATE', 'UPDATE', 'DELETE', 'LOCK', 'UNLOCK', 'EXPIRE', 'RENEW', 'FAILED',
        'CONFIRM', 'FORCE_CHANGE', 'CANCEL_FORCE_CHANGE', 'DISABLE', 'AUTO_LOCK', 'LOGIN', 'LOGOUT',
        'ASSIGN_ACCOUNT', 'REVOKE_ACCOUNT', 'REVOKE_ROLE', 'ASSIGN_ROLE', 'ASSIGN_SCHEME', 'REVOKE_SCHEME',
        'SET_DEFAULT_ACTIVITY', 'ENABLE'];
    const views = {
        current: {title: 'Currently logged-in users', endpoint: 'searchLoggedInUsers',
            description: 'Inspect open application sessions across all accounts.', states: ['all', 'active', 'idle'],
            note: 'One row represents one session. Active sessions have valid access tokens. Idle sessions have expired access tokens but can still renew. This does not prove that a user is currently at their device.'},
        history: {title: 'Login history', endpoint: 'searchLoginHistory',
            description: 'Search successful application logins and follow each session through closure or expiration.',
            states: ['all', 'open', 'active', 'idle', 'closed', 'expired', 'ended'],
            note: 'One row represents one application session. Failed credential checks appear under Authentication events.'},
        authentication: {title: 'Authentication events', endpoint: 'searchAuthenticationEvents',
            description: 'Investigate credential checks, failed attempts and required credential changes.',
            states: ['all', 'success', 'failed', 'expired_credential', 'change_required'],
            note: 'A credential check is one authentication step, not necessarily a completed login. Application names are not recorded for these checks.'},
        audit: {title: 'Security audit', endpoint: 'searchSecurityAudit',
            description: 'Review recorded changes to accounts, credentials, applications and authentication configuration.',
            states: ['all', ...actionCodes],
            note: 'Historical records retain entity IDs after deletion. Actor IDs identify who performed the change. This view contains persisted security events; daemon runtime messages remain in the configured server logs.'}
    };
    const view = views[root.dataset.view];
    let appliedFilters = {};
    let start = 0;
    let snapshot = null;
    let activeRequest = null;
    let requestNumber = 0;
    let ready = false;
    let denied = false;

    /** @brief Create elements using textContent so stored event text cannot inject HTML. */
    function element(tag, value, className) {
        const node = document.createElement(tag);
        node.textContent = value ?? '';
        if (className) {
            node.className = className;
        }
        return node;
    }

    /** @brief Format SQLite UTC datetimes in the viewer's local time zone. */
    function dateText(value) {
        if (!value) {
            return 'Not recorded';
        }
        const date = new Date(value.replace(' ', 'T').replace(/Z$/, '') + 'Z');
        return Number.isNaN(date.getTime()) ? 'Not recorded' : date.toLocaleString();
    }

    /** @brief Resolve known status names, leaving unknown historical codes readable. */
    function statusText(value) {
        const index = actionCodes.indexOf(value);
        return index >= 0 ? actionLabels[index] : statuses[value] || value;
    }

    /** @brief Present metadata without revealing token identifiers or arbitrary extra data. */
    function details(row) {
        const node = document.createElement('details');
        node.append(element('summary', 'View details'));
        const list = document.createElement('dl');
        const entries = [['Event ID', row.eventId], ['Account ID', row.accountUUID], ['Actor ID', row.actor],
            ['Target / slot / scheme', row.target], ['Description', row.description], ['User agent', row.userAgent],
            ['TLS common name', row.tlsCN]];
        if (root.dataset.view === 'current' || root.dataset.view === 'history') {
            const reasons = {2: 'Session expired', 3: 'User logout', 4: 'Session revoked', 100: 'Other'};
            entries.push(['Access token expires', dateText(row.accessExpiresAt)],
                ['Refresh token expires', dateText(row.refreshExpiresAt)], ['Session ended', dateText(row.endedAt)],
                ['End reason', row.code ? reasons[row.code] || `Code ${row.code}` : 'Not recorded']);
        } else if (row.code) {
            entries.push(['Result / action code', row.code]);
        }
        entries.filter(([, value]) => value !== '' && value != null).forEach(([label, value]) => {
            list.append(element('dt', label), element('dd', value));
        });
        node.append(list);
        return node;
    }

    /** @brief Render a page and counts from the same server response. */
    function render(data) {
        rows.replaceChildren();
        data.data.forEach(row => {
            const tr = document.createElement('tr');
            const account = element('td', row.displayName || row.accountUUID || 'Not applicable');
            if (row.displayName && row.accountUUID) {
                account.append(element('small', row.accountUUID));
            }
            const status = element('td', statusText(row.status));
            if (row.description) {
                status.append(element('small', row.description));
            }
            const metadata = document.createElement('td');
            metadata.append(details(row));
            tr.append(element('td', dateText(row.occurredAt)), account, element('td', row.appName || 'Not recorded'),
                element('td', categories[row.category] || row.category), status, element('td', row.ip || 'Not recorded'), metadata);
            rows.append(tr);
        });
        if (!data.data.length) {
            const cell = element('td', 'No log records match these filters.');
            cell.colSpan = 7;
            const tr = document.createElement('tr');
            tr.append(cell);
            rows.append(tr);
        }
        document.getElementById('log-matches').textContent = number.format(data.recordsFiltered);
        document.getElementById('log-accounts').textContent = number.format(data.accountsCount);
        document.getElementById('log-total').textContent = number.format(data.recordsTotal);
        document.getElementById('log-page').textContent = data.recordsFiltered
            ? `${number.format(data.data.length ? start + 1 : 0)}–${number.format(start + data.data.length)} of ${number.format(data.recordsFiltered)} matching records`
            : '0 matching records';
        previous.disabled = start === 0;
        next.disabled = start + data.length >= data.recordsFiltered || start + data.length > 10000000;
        exportButton.disabled = data.data.length === 0;
    }

    /** @brief Fetch the latest applied filters; ignore superseded responses. */
    async function load() {
        if (!ready || denied) {
            return;
        }
        const sequence = ++requestNumber;
        if (activeRequest) {
            activeRequest.abort();
        }
        root.setAttribute('aria-busy', 'true');
        [refresh, exportButton, previous, next].forEach(button => { button.disabled = true; });
        updated.textContent = 'Loading log records…';
        const argumentsJSON = {...appliedFilters, start, length: Number(document.getElementById('log-length').value),
            sort: document.getElementById('log-sort').value, direction: document.getElementById('log-direction').value};
        try {
            activeRequest = $.ajax({url: `/api/v1/${view.endpoint}`, type: 'GET', data: JSON.stringify(argumentsJSON),
                dataType: 'json', timeout: 15000});
            const data = await activeRequest;
            if (sequence !== requestNumber) {
                return;
            }
            if (!data || !Array.isArray(data.data) || data.data.length > argumentsJSON.length ||
                !['recordsTotal', 'recordsFiltered', 'accountsCount', 'start', 'length', 'generatedAt'].every(key =>
                    Number.isSafeInteger(data[key]) && data[key] >= 0)) {
                throw new Error('Invalid log response');
            }
            if (start > 0 && start >= data.recordsFiltered) {
                start = Math.max(0, Math.floor((data.recordsFiltered - 1) / data.length) * data.length);
                load();
                return;
            }
            snapshot = {...data, filters: argumentsJSON};
            render(data);
            error.hidden = true;
            updated.textContent = `Updated ${new Date(data.generatedAt * 1000).toLocaleTimeString()}`;
        } catch (failure) {
            if (sequence !== requestNumber) {
                return;
            }
            denied = failure.status === 401 || failure.status === 403;
            error.textContent = denied ? 'You do not have permission to view these logs. Contact an administrator for the required read permissions.'
                : 'Log records could not be loaded. Refresh to try again.';
            error.hidden = false;
            snapshot = null;
            rows.replaceChildren();
            ['log-matches', 'log-accounts', 'log-total'].forEach(id => { document.getElementById(id).textContent = '—'; });
            document.getElementById('log-page').textContent = '';
            updated.textContent = 'Logs unavailable';
        } finally {
            if (sequence === requestNumber) {
                activeRequest = null;
                refresh.disabled = denied;
                root.setAttribute('aria-busy', 'false');
            }
        }
    }

    /** @brief Apply exact filters and convert local date bounds into UTC epoch seconds. */
    function applyFilters() {
        const filters = {};
        const from = document.getElementById('log-from');
        const to = document.getElementById('log-to');
        to.setCustomValidity('');
        if (from.value && to.value && from.value > to.value) {
            to.setCustomValidity('The end date must be on or after the start date.');
        }
        if (!form.reportValidity()) {
            return;
        }
        new FormData(form).forEach((value, key) => {
            if (value && !document.getElementById(`log-${key === 'accountUUID' ? 'account' : key === 'appName' ? 'app' : key}`)?.disabled) {
                filters[key] = key === 'from' || key === 'to' ? Math.floor(new Date(value).getTime() / 1000) : value;
            }
        });
        appliedFilters = filters;
        start = 0;
        load();
    }

    document.getElementById('apptitle').textContent = view.title;
    document.getElementById('pageDescription').textContent = view.description;
    document.getElementById('log-caption').textContent = view.title;
    document.getElementById('log-note').textContent = view.note;
    view.states.forEach(state => { document.getElementById('log-status').add(new Option(statusText(state), state)); });
    if (root.dataset.view === 'audit') {
        document.getElementById('log-category-label').hidden = false;
        Object.entries(categories).filter(([key]) => !['sessions', 'authentication'].includes(key)).forEach(([key, label]) => {
            document.getElementById('log-category').add(new Option(label, key));
        });
    }
    if (root.dataset.view === 'authentication') {
        document.getElementById('log-app-label').hidden = true;
        document.getElementById('log-app').disabled = true;
    }
    document.getElementById('log-auto').checked = root.dataset.view === 'current';
    form.addEventListener('submit', event => { event.preventDefault(); applyFilters(); });
    form.addEventListener('reset', () => {
        // Native reset runs after this event; apply the reset values on the next task.
        setTimeout(applyFilters, 0);
    });
    document.getElementById('log-to').addEventListener('input', () => { document.getElementById('log-to').setCustomValidity(''); });
    document.getElementById('log-from').addEventListener('input', () => { document.getElementById('log-to').setCustomValidity(''); });
    ['log-sort', 'log-direction', 'log-length'].forEach(id => {
        document.getElementById(id).addEventListener('change', () => { start = 0; load(); });
    });
    refresh.addEventListener('click', load);
    previous.addEventListener('click', () => { start = Math.max(0, start - Number(document.getElementById('log-length').value)); load(); });
    next.addEventListener('click', () => { start += Number(document.getElementById('log-length').value); load(); });
    exportButton.addEventListener('click', () => {
        if (!snapshot) {
            return;
        }
        const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot, null, 2)], {type: 'application/json'}));
        const link = document.createElement('a');
        link.href = url;
        link.download = `${root.dataset.view}-logs-${new Date().toISOString().slice(0, 10)}.json`;
        link.click();
        setTimeout(() => { URL.revokeObjectURL(url); }, 1000);
    });
    // Use the portal's existing token refresh flow before protected log reads.
    ufad3SessionReady.then(() => {
        ready = true;
        load();
    });
    const timer = setInterval(() => {
        if (!document.hidden && !activeRequest && document.getElementById('log-auto').checked) {
            load();
        }
    }, 30000);
    window.addEventListener('pagehide', () => { clearInterval(timer); activeRequest?.abort(); });
}());
