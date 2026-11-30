/** @file Global settings editor with saved/active values and explicit restart confirmation. */
(function () {
    'use strict';
    const root = document.getElementById('global-settings');
    const form = document.getElementById('global-settings-form');
    const fields = document.getElementById('settings-fields');
    const error = document.getElementById('settings-error');
    const status = document.getElementById('settings-status');
    const notice = document.getElementById('settings-restart-notice');
    const save = document.getElementById('settings-save');
    const saveRestart = document.getElementById('settings-save-restart');
    const reload = document.getElementById('settings-reload');
    const restart = document.getElementById('settings-restart');
    const confirmRestart = document.getElementById('settings-confirm-restart');
    let snapshot = null;
    let busy = false;
    let deniedWrite = false;
    let restarting = false;
    let restartTimer = null;
    const controls = new Map();

    /** @brief Create content without interpreting server strings as HTML. */
    function element(tag, text, className) {
        const node = document.createElement(tag);
        node.textContent = text;
        if (className) {
            node.className = className;
        }
        return node;
    }

    /** @brief Collect typed input values using the server's allowlisted schema. */
    function values() {
        const result = {};
        for (const setting of snapshot.settings) {
            const input = controls.get(setting.key);
            result[setting.key] = setting.type === 'boolean' ? input.checked :
                setting.type === 'integer' ? Number(input.value) : input.value;
        }
        return result;
    }

    /** @brief Detect unsaved changes before allowing a disruptive restart. */
    function dirty() {
        return snapshot && snapshot.settings.some(setting => values()[setting.key] !== setting.value);
    }

    /** @brief Keep reads available after write denial and block overlapping operations. */
    function updateButtons() {
        fields.disabled = busy || !snapshot || deniedWrite || restarting;
        save.disabled = fields.disabled || !dirty();
        saveRestart.disabled = save.disabled || !snapshot?.restartAvailable;
        reload.disabled = busy || restarting;
        restart.disabled = busy || restarting || deniedWrite || !snapshot || !snapshot.restartAvailable || dirty();
        root.setAttribute('aria-busy', String(busy));
    }

    /** @brief Display validation and authorization failures without discarding form edits. */
    function failure(xhr) {
        if (xhr.status === 403 && snapshot) {
            deniedWrite = true;
        }
        error.textContent = xhr.status === 403 ? 'You do not have permission for this action. Global settings require CONFIG_READ to view and CONFIG_WRITE to change or restart.' :
            xhr.responseJSON?.message || 'The request failed. Check the connection and reload before trying again.';
        error.hidden = false;
    }

    /** @brief Render the saved configuration and mark each value that differs from startup. */
    function render(data) {
        if (!data || !Array.isArray(data.settings) || !data.settings.length || !Number.isSafeInteger(data.revision)) {
            throw new Error('Invalid global settings response');
        }
        snapshot = data;
        restarting = Boolean(data.restartPending);
        fields.replaceChildren();
        controls.clear();
        const groups = new Map();
        data.settings.forEach((setting, index) => {
            if (!groups.has(setting.group)) {
                const card = element('section', '', 'card mb-4');
                const body = element('div', '', 'card-body');
                body.append(element('h2', setting.group, 'h5 mb-3'));
                if (setting.group === 'Registration') {
                    body.append(element('p', 'Public self-registration is not implemented yet. These policies are saved for the registration flow; enabling them does not activate registration.', 'text-muted'));
                }
                if (setting.group === 'Resource monitor') {
                    body.append(element('p', 'Sampling intervals control the fast, medium and long histories on the Performance page. Restarting clears the in-memory history.', 'text-muted'));
                }
                card.append(body);
                fields.append(card);
                groups.set(setting.group, body);
            }
            const container = element('div', '', 'mb-3');
            const input = document.createElement('input');
            input.id = `global-setting-${index}`;
            input.dataset.setting = setting.key;
            input.type = setting.type === 'boolean' ? 'checkbox' : setting.type === 'integer' ? 'number' : 'text';
            input.className = setting.type === 'boolean' ? 'form-check-input me-2' : 'form-control';
            const label = element('label', setting.label, setting.type === 'boolean' ? 'form-check-label' : 'form-label');
            label.htmlFor = input.id;
            if (setting.type === 'boolean') {
                container.classList.add('form-check');
                input.checked = setting.value;
                container.append(input, label);
            } else {
                input.value = setting.value;
                input.required = true;
                if (setting.type === 'integer') {
                    input.min = setting.minimum;
                    input.max = setting.maximum;
                    input.step = 1;
                } else {
                    input.maxLength = 512;
                }
                container.append(label, input);
            }
            container.append(element('small', 'Requires restart', 'd-block text-muted'));
            if (setting.key === 'UserInfo.DisplayFormat') {
                // Split braces so MantidsLang never interprets the example as a template tag.
                container.append(element('small', 'Use account field tags, for example ' + '{{' + 'FIRSTNAME}} ' + '{{' + 'LASTNAME}} - ' + '{{' + 'USERNAME}}.', 'd-block text-muted'));
            }
            if (setting.value !== setting.activeValue) {
                container.append(element('small', `Active: ${setting.activeValue} · Saved value pending restart`, 'd-block text-warning-emphasis'));
            }
            controls.set(setting.key, input);
            groups.get(setting.group).append(container);
        });
        notice.hidden = !data.restartRequired;
        const count = data.settings.filter(setting => setting.value !== setting.activeValue).length;
        notice.textContent = `${count} saved setting${count === 1 ? '' : 's'} pending. Restart the service to apply.`;
        status.textContent = restarting ? 'Restart requested. Wait a few seconds, then reload this page to reconnect.' :
            data.restartRequired ? 'Saved configuration loaded.' : 'Saved settings match the running service.';
        error.hidden = true;
        if (restarting) {
            waitForRestart();
        }
        updateButtons();
    }

    /** @brief Wait for a new process generation before reloading the page. */
    function waitForRestart() {
        if (restartTimer !== null) {
            return;
        }
        const revision = snapshot.revision;
        const started = Date.now();
        status.textContent = 'Restart requested. Waiting for the service to return…';
        /** @brief Poll sequentially through temporary outages without overlapping requests. */
        async function check() {
            try {
                const data = await $.ajax({url: '/api/v1/getGlobalSettings', type: 'GET',
                    dataType: 'json', cache: false, timeout: 5000});
                if (Number.isSafeInteger(data.revision) && data.revision !== revision &&
                    data.restartAvailable && !data.restartPending) {
                    window.location.reload();
                    return;
                }
                if (data.revision === revision && !data.restartPending && Date.now() - started > 5000) {
                    render(data);
                    error.textContent = 'The service could not restart. Check the service logs and try again.';
                    error.hidden = false;
                    restartTimer = null;
                    return;
                }
            } catch (xhr) {
                // Connection failures are expected while the daemon replaces its process.
            }
            if (Date.now() - started >= 120000) {
                status.textContent = 'The service has not returned yet. Reload this page to try reconnecting.';
                restartTimer = null;
                return;
            }
            restartTimer = setTimeout(check, 1500);
        }
        restartTimer = setTimeout(check, 1500);
    }

    /** @brief Load authoritative saved values; a failed reload preserves the existing form. */
    async function load() {
        busy = true;
        updateButtons();
        try {
            render(await $.ajax({url: '/api/v1/getGlobalSettings', type: 'GET', dataType: 'json', timeout: 15000}));
        } catch (xhr) {
            failure(xhr);
            status.textContent = 'Global settings could not be loaded.';
        } finally {
            busy = false;
            updateButtons();
        }
    }

    form.addEventListener('input', updateButtons);
    form.addEventListener('change', updateButtons);
    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (save.disabled || !form.reportValidity()) {
            return;
        }
        const restartAfterSave = event.submitter === saveRestart;
        busy = true;
        updateButtons();
        try {
            render(await $.ajax({url: '/api/v1/updateGlobalSettings', type: 'PUT', contentType: 'application/json',
                data: JSON.stringify({revision: snapshot.revision, values: values()}), dataType: 'json', timeout: 15000}));
            status.textContent = 'Settings saved.';
            if (restartAfterSave) {
                bootstrap.Modal.getOrCreateInstance(document.getElementById('restart-confirmation')).show();
            }
        } catch (xhr) {
            failure(xhr);
        } finally {
            busy = false;
            updateButtons();
        }
    });
    reload.addEventListener('click', load);
    restart.addEventListener('click', () => {
        bootstrap.Modal.getOrCreateInstance(document.getElementById('restart-confirmation')).show();
    });
    confirmRestart.addEventListener('click', async () => {
        confirmRestart.disabled = true;
        busy = true;
        updateButtons();
        try {
            await $.ajax({url: '/api/v1/restartService', type: 'POST', contentType: 'application/json',
                data: JSON.stringify({confirm: true}), dataType: 'json', timeout: 15000});
            restarting = true;
            waitForRestart();
            error.hidden = true;
            bootstrap.Modal.getInstance(document.getElementById('restart-confirmation')).hide();
        } catch (xhr) {
            failure(xhr);
        } finally {
            confirmRestart.disabled = false;
            busy = false;
            updateButtons();
        }
    });
    window.addEventListener('pagehide', () => { clearTimeout(restartTimer); });
    window.addEventListener('beforeunload', event => {
        if (dirty() && !restarting) {
            event.preventDefault();
            event.returnValue = '';
        }
    });
    ufad3SessionReady.then(load).catch(() => {
        status.textContent = 'Sign in to load global settings.';
    });
}());
