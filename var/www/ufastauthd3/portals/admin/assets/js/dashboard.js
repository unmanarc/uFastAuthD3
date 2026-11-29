/** @file Administration dashboard: aggregate statistics, activity and security checks. */
(function () {
    'use strict';

    const root = document.getElementById('adminDashboard');
    const refresh = document.getElementById('refreshDashboard');
    const feedback = document.getElementById('dashboardError');
    const updated = document.getElementById('dashboardUpdated');
    const number = new Intl.NumberFormat();
    const severityLabels = {danger: 'High priority', warning: 'Review', info: 'Recommendation'};
    let snapshot = null;
    let pending = false;
    let timer = null;
    let accessDenied = false;

    // Each count has a specific unit and destination; do not sum overlapping records.
    const checks = [
        {metric: 'configuration.plaintextSlots', severity: 'danger', title: 'Plaintext password storage',
            description: 'Password slots store secrets without hashing. Change their storage function and rotate affected credentials.', href: '/authentication-slots'},
        {metric: 'configuration.unsaltedSlots', severity: 'warning', title: 'Unsalted password hashing',
            description: 'Password slots use unsalted SHA-256 or SHA-512. Review the hashing configuration and plan credential rotation.', href: '/authentication-slots'},
        {metric: 'configuration.schemesWithoutRequiredSlots', severity: 'danger', title: 'Schemes without mandatory steps',
            description: 'Authentication schemes have no required credential slots. Add mandatory authentication steps before using them.', href: '/authentication-schemes'},
        {metric: 'configuration.missingDefaultScheme', severity: 'danger', title: 'Default authentication scheme missing',
            description: 'The global default scheme is missing or references a deleted scheme. Select a valid default for new applications.', href: '/authentication-schemes'},
        {metric: 'configuration.applicationsMissingKeys', severity: 'danger', title: 'Applications missing token keys',
            description: 'Applications lack a signing or validation key. Review their token settings so tokens can be issued and verified.', href: '/applications'},
        {metric: 'configuration.administratorsWithoutTotp', severity: 'warning', title: 'Administrators without usable TOTP',
            description: 'Enabled, confirmed, unblocked and unexpired administrators have no unlocked, unexpired TOTP credential. Review enrollment and enforce a suitable sign-in scheme.', href: '/accounts'},
        {metric: 'configuration.applicationsWithHttpUrls', severity: 'warning', title: 'Applications with HTTP URLs',
            description: 'Applications have HTTP redirect, callback or origin URLs. Prefer HTTPS; verify whether any localhost development exceptions are intentional.', href: '/applications'},
        {metric: 'configuration.skippableExpiredSlots', severity: 'warning', title: 'Expired credentials can be skipped',
            description: 'Authentication slots allow skipping an expired credential. Confirm that this exception matches your security policy.', href: '/authentication-slots'},
        {metric: 'configuration.accountsWithoutCredentials', severity: 'warning', title: 'Enabled accounts without credentials',
            description: 'Enabled, confirmed, unblocked and unexpired accounts have no stored credentials. Review their provisioning.', href: '/accounts'},
        {metric: 'credentials.expired', severity: 'warning', title: 'Expired secrets',
            description: 'Stored account credentials have reached their expiration date. Review affected accounts and renew or remove those secrets.', href: '/accounts'},
        {metric: 'credentials.expiringSoon', severity: 'info', title: 'Secrets expiring within 7 days',
            description: 'Stored account credentials expire during the next seven days. Arrange renewal before access is affected.', href: '/accounts'},
        {metric: 'credentials.locked', severity: 'warning', title: 'Locked credentials',
            description: 'Account credentials are locked. Investigate repeated failures before unlocking or resetting them.', href: '/accounts'},
        {metric: 'credentials.mustChange', severity: 'info', title: 'Mandatory credential changes',
            description: 'Account credentials require a change on the next sign-in. Follow up on pending rotations.', href: '/accounts'},
        {metric: 'configuration.schemesWithoutRequiredTotp', severity: 'info', title: 'Schemes without mandatory TOTP',
            description: 'Authentication schemes do not require a TOTP step. Review where stronger authentication is appropriate; optional TOTP is not enforced.', href: '/authentication-schemes'}
    ];

    /** @brief Resolve a known metric path from the aggregate response. */
    function metric(data, path) {
        const [section, key] = path.split('.');
        return data[section]?.[key];
    }

    /** @brief Reject incomplete responses instead of displaying misleading healthy counts. */
    function validate(data) {
        const paths = new Set(checks.map(check => check.metric));
        root.querySelectorAll('[data-metric]').forEach(element => paths.add(element.dataset.metric));
        return data && Number.isFinite(data.generatedAt) &&
            Array.from(paths).every(path => Number.isSafeInteger(metric(data, path)) && metric(data, path) >= 0) &&
            Array.isArray(data.daily) && data.daily.length === 7 && data.daily.every(entry =>
                Number.isFinite(entry.date) && Number.isSafeInteger(entry.signIns) && entry.signIns >= 0 &&
                Number.isSafeInteger(entry.failedChecks) && entry.failedChecks >= 0);
    }

    /** @brief Render the seven-day chart with an equivalent accessible data table. */
    function renderActivity(data) {
        const chart = document.getElementById('dashboardActivityChart');
        const rows = document.getElementById('dashboardActivityRows');
        chart.replaceChildren();
        rows.replaceChildren();
        const maximum = Math.max(1, ...data.daily.flatMap(entry => [entry.signIns, entry.failedChecks]));
        data.daily.forEach(entry => {
            const date = new Date(entry.date * 1000);
            const label = date.toLocaleDateString('en-GB', {day: 'numeric', month: 'short', timeZone: 'UTC'});
            const group = document.createElement('div');
            group.className = 'dashboard-chart-day';
            const bars = document.createElement('div');
            bars.className = 'dashboard-chart-bars';
            ['signIns', 'failedChecks'].forEach(key => {
                const bar = document.createElement('div');
                bar.className = `dashboard-chart-bar dashboard-bar-${key}`;
                bar.style.height = `${entry[key] / maximum * 100}%`;
                bar.title = `${label}: ${number.format(entry[key])} ${key === 'signIns' ? 'sign-ins' : 'failed checks'}`;
                bars.append(bar);
            });
            const caption = document.createElement('span');
            caption.textContent = label;
            group.append(bars, caption);
            chart.append(group);
            const row = document.createElement('tr');
            [label, number.format(entry.signIns), number.format(entry.failedChecks)].forEach((value, index) => {
                const cell = document.createElement(index === 0 ? 'th' : 'td');
                if (index === 0) {
                    cell.scope = 'row';
                }
                cell.textContent = value;
                row.append(cell);
            });
            rows.append(row);
        });
        document.getElementById('dashboardActivityEmpty').hidden = data.daily.some(entry => entry.signIns || entry.failedChecks);
    }

    /** @brief Present failing rules by priority and optionally show passing rules. */
    function renderChecks() {
        if (!snapshot) {
            return;
        }
        const failures = checks.filter(check => metric(snapshot, check.metric) > 0);
        const high = failures.filter(check => check.severity === 'danger').length;
        document.getElementById('dashboardFindingCount').textContent = number.format(failures.length);
        document.getElementById('dashboardFindingSummary').textContent = `${high} high priority · ${checks.length} checks evaluated`;
        document.getElementById('securityMetric').classList.toggle('dashboard-metric-alert', failures.length > 0);
        document.getElementById('dashboardSecurityStatus').textContent = failures.length
            ? `${failures.length} of ${checks.length} checks need attention. Start with the highest priority findings.`
            : `All ${checks.length} configured checks passed. No findings in this snapshot.`;
        const container = document.getElementById('dashboardSecurityChecks');
        container.replaceChildren();
        const order = {danger: 0, warning: 1, info: 2};
        const sorted = [...checks].sort((left, right) =>
            Number(metric(snapshot, left.metric) === 0) - Number(metric(snapshot, right.metric) === 0) ||
            order[left.severity] - order[right.severity]);
        sorted.forEach(check => {
            const count = metric(snapshot, check.metric);
            if (count === 0 && !document.getElementById('showPassingChecks').checked) {
                return;
            }
            const item = document.createElement('article');
            item.className = `dashboard-check dashboard-check-${count ? check.severity : 'passing'}`;
            const body = document.createElement('div');
            const heading = document.createElement('h3');
            const title = document.createElement('a');
            title.href = check.href;
            title.textContent = check.title;
            heading.append(title);
            const description = document.createElement('p');
            description.textContent = count ? check.description : 'No matching findings in this snapshot.';
            body.append(heading, description);
            const status = document.createElement('div');
            status.className = 'dashboard-check-status';
            const badge = document.createElement('span');
            badge.className = 'dashboard-check-priority';
            badge.textContent = count ? severityLabels[check.severity] : 'Passed';
            const value = document.createElement('strong');
            value.textContent = number.format(count);
            status.append(badge, value);
            item.append(body, status);
            container.append(item);
        });
    }

    /** @brief Load a complete snapshot and retain clearly marked stale data on transient errors. */
    async function loadDashboard() {
        if (pending || accessDenied) {
            return;
        }
        pending = true;
        refresh.disabled = true;
        root.setAttribute('aria-busy', 'true');
        try {
            const data = await $.ajax({url: '/api/v1/getDashboard', type: 'GET', data: '{}', dataType: 'json', timeout: 15000});
            if (!validate(data)) {
                throw new Error('Incomplete dashboard response');
            }
            snapshot = data;
            root.querySelectorAll('[data-metric]').forEach(element => {
                element.textContent = number.format(metric(data, element.dataset.metric));
            });
            renderActivity(data);
            renderChecks();
            feedback.hidden = true;
            root.classList.remove('dashboard-stale');
            updated.textContent = `Updated ${new Date(data.generatedAt * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'})} · Refreshes every minute`;
        } catch (error) {
            accessDenied = error.status === 401 || error.status === 403;
            feedback.textContent = accessDenied
                ? 'Dashboard access requires account, authentication, application and configuration read permissions. Use the navigation to open the sections available to you.'
                : 'Statistics could not be updated. Use Refresh to try again.';
            feedback.hidden = false;
            root.classList.add('dashboard-stale');
            updated.textContent = snapshot
                ? `Data may be out of date · Last successful update ${new Date(snapshot.generatedAt * 1000).toLocaleTimeString()}`
                : 'Statistics unavailable';
            if (accessDenied) {
                clearInterval(timer);
            }
        } finally {
            pending = false;
            refresh.disabled = accessDenied;
            root.setAttribute('aria-busy', 'false');
        }
    }

    refresh.addEventListener('click', loadDashboard);
    document.getElementById('showPassingChecks').addEventListener('change', renderChecks);
    // Wait for the existing cookie refresh flow before sending protected requests.
    ufad3SessionReady.then(function () {
        loadDashboard();
        timer = setInterval(function () {
            if (!document.hidden) {
                loadDashboard();
            }
        }, 60000);
    });
}());
