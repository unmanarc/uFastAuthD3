/** @file Shared progressive enhancements for Bootstrap and DataTables portals. */
(function () {
    'use strict';

    /** @brief Interpret stored account boolean strings without JavaScript truthiness. */
    function parseBooleanField(value) {
        return value === true || value === 1 ||
            (typeof value === 'string' && ['true', '1', 'on'].includes(value.trim().toLowerCase()));
    }

    /** @brief Serialize checkbox fields using the string format accepted by the account API. */
    function readAccountFieldValue(field) {
        if (field.dataset.imageLoading === 'true') {
            showTextToastError('Please wait for the selected image to finish loading.');
            throw new Error('Image loading is still in progress.');
        }
        return field.type === 'checkbox' ? String(field.checked) : $(field).val();
    }

    /** @brief Create accessible group boxes in the configured group order, without rendering empty or hidden groups. */
    function createAccountFieldGroups(container, fields) {
        const groups = new Map();
        container.replaceChildren();
        const sorted = [...fields].sort(function (a, b) {
            return Number(!a.groupName) - Number(!b.groupName) ||
                (a.groupOrderPriority ?? 2147483647) - (b.groupOrderPriority ?? 2147483647) ||
                (a.groupName || '').localeCompare(b.groupName || '');
        });
        sorted.forEach(function (field) {
            const name = field.groupName || '';
            if (groups.has(name)) {
                return;
            }
            const box = document.createElement('fieldset');
            box.className = 'account-field-group border rounded p-3 mb-3 text-start';
            const legend = document.createElement('legend');
            legend.className = 'float-none w-auto px-2 fs-6 fw-semibold';
            legend.textContent = name || 'General';
            const table = document.createElement('table');
            table.className = 'account-field-table';
            // Share the same label/control split across every group, regardless of its contents.
            const columns = document.createElement('colgroup');
            const labelColumn = document.createElement('col');
            labelColumn.className = 'account-field-label-column';
            columns.append(labelColumn, document.createElement('col'));
            const body = document.createElement('tbody');
            table.append(columns, body);
            box.append(legend, table);
            container.append(box);
            groups.set(name, body);
        });
        return groups;
    }

    /** @brief Populate the account control safely, including its compact mobile name. */
    function setAccountName(value) {
        const name = typeof value === 'string' && value.trim() ? value.trim() : 'My account';
        const welcome = document.getElementById('welcome');
        const avatar = document.getElementById('accountAvatar');
        const menu = document.getElementById('profileMenu');
        if (welcome) {
            welcome.textContent = name;
        }
        if (avatar) {
            const parts = name.split(/\s+/u);
            const initials = [parts[0], ...(parts.length > 1 ? [parts.at(-1)] : [])]
                .map(part => Array.from(part)[0]).join('').toLocaleUpperCase();
            avatar.replaceChildren(document.createTextNode(initials));
            avatar.classList.remove('has-account-image');
        }
        if (menu) {
            menu.setAttribute('aria-label', `Account menu for ${name}`);
            menu.title = name;
        }
    }

    /** @brief Reset only the selected editor's tabs, including Bootstrap accessibility state. */
    function resetEditorTabs(selector, tabSelector) {
        const modal = document.querySelector(selector);
        modal.querySelectorAll('.nav-link[data-bs-toggle="tab"]').forEach(tab => {
            tab.classList.remove('active');
            tab.setAttribute('aria-selected', 'false');
            tab.setAttribute('tabindex', '-1');
        });
        modal.querySelectorAll('.tab-pane').forEach(pane => pane.classList.remove('show', 'active'));
        const tab = modal.querySelector(tabSelector || '.nav-link[data-bs-toggle="tab"]');
        bootstrap.Tab.getOrCreateInstance(tab).show();
    }

    /** @brief Hide stale editor fields during reads and provide a local retry on failure. */
    function setEditorState(selector, state, retry) {
        const modal = document.querySelector(selector);
        const content = modal.querySelector('.tab-content');
        // Keep keyboard focus inside the dialog when a reload removes its focused retry button or field.
        const activeElement = document.activeElement;
        const restoreFocus = modal.contains(activeElement) &&
            (content.contains(activeElement) || activeElement.closest('.editor-feedback'));
        content.classList.toggle('d-none', state !== 'ready');
        content.setAttribute('aria-busy', String(state === 'loading'));
        let feedback = modal.querySelector('.editor-feedback');
        if (!feedback) {
            feedback = document.createElement('div');
            feedback.className = 'editor-feedback alert mt-3';
            content.before(feedback);
        }
        feedback.classList.toggle('d-none', state === 'ready');
        feedback.classList.toggle('alert-danger', state === 'error');
        feedback.classList.toggle('alert-light', state !== 'error');
        feedback.setAttribute('role', state === 'error' ? 'alert' : 'status');
        feedback.replaceChildren(document.createTextNode(state === 'error'
            ? 'Unable to load this item. Please try again. ' : 'Loading details…'));
        if (state === 'error') {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-outline-danger btn-sm';
            button.textContent = 'Try again';
            button.addEventListener('click', retry);
            feedback.append(button);
        }
        if (restoreFocus && modal.classList.contains('show')) {
            modal.querySelector('.nav-link.active').focus();
        }
    }

    /** @brief Switch nested editors after transitions and restore the parent even when Escape closes the child. */
    function showChildEditor(parentSelector, childSelector) {
        const parent = document.querySelector(parentSelector);
        const child = document.querySelector(childSelector);
        $(child).one('hidden.bs.modal', function () {
            bootstrap.Modal.getOrCreateInstance(parent).show();
        });
        $(parent).one('hidden.bs.modal', function () {
            bootstrap.Modal.getOrCreateInstance(child).show();
        });
        bootstrap.Modal.getOrCreateInstance(parent).hide();
    }

    window.portalUI = Object.freeze({parseBooleanField, readAccountFieldValue, createAccountFieldGroups, setAccountName,
        resetEditorTabs, setEditorState, showChildEditor});

    /** @brief Configure shared table controls before page-specific initialization. */
    function configureTables() {
        if (!window.DataTable) {
            return;
        }
        $.extend(true, DataTable.defaults, {
            pageLength: 10,
            searchDelay: 350,
            language: {
                search: 'Search',
                searchPlaceholder: 'Search records…',
                lengthMenu: '_MENU_ per page',
                emptyTable: 'No records yet.',
                zeroRecords: 'No matching records. Try a different search.',
                info: 'Showing _START_–_END_ of _TOTAL_ records',
                infoEmpty: 'No records to show',
                infoFiltered: '(filtered from _MAX_ records)',
                processing: 'Loading records…'
            }
        });
        // Replace blocking technical alerts with a local, recoverable table error.
        DataTable.ext.errMode = function (settings, technicalNote, message) {
            console.error(message);
            showTableError(settings);
        };
    }

    /** @brief Keep table failures next to their controls and offer a safe read retry. */
    function showTableError(settings) {
        const container = settings.nTableWrapper;
        if (!container || container.querySelector('.table-error')) {
            return;
        }
        const feedback = document.createElement('div');
        feedback.className = 'table-error alert alert-danger d-flex flex-wrap align-items-center gap-3';
        feedback.setAttribute('role', 'alert');
        const message = document.createElement('span');
        message.textContent = 'We could not load these records. Please try again.';
        const retry = document.createElement('button');
        retry.type = 'button';
        retry.className = 'btn btn-outline-danger btn-sm';
        retry.textContent = 'Try again';
        retry.addEventListener('click', function () {
            feedback.remove();
            new DataTable.Api(settings).ajax.reload(null, false);
        });
        feedback.append(message, retry);
        container.prepend(feedback);
    }

    /** @brief Make wide data tables scroll locally without moving page controls. */
    function enhanceTable(table) {
        if (table.closest('.table-scroll, .table-responsive, .dt-scroll')) {
            return;
        }
        const region = document.createElement('div');
        region.className = 'table-scroll';
        region.tabIndex = 0;
        region.setAttribute('role', 'region');
        region.setAttribute('aria-label', 'Data table. Scroll horizontally to see all columns.');
        table.before(region);
        region.append(table);
    }

    /** @brief Give dynamically generated icon controls a visible hint and accessible name. */
    function enhanceButton(button) {
        if (button.textContent.trim() || button.hasAttribute('aria-label')) {
            return;
        }
        const actions = [
            ['.fa-edit, .fa-pen, .fa-pen-to-square', 'Edit'],
            ['.fa-trash, .fa-trash-can, .fa-remove', 'Delete'],
            ['.fa-arrow-up, .fa-chevron-up', 'Move up'],
            ['.fa-arrow-down, .fa-chevron-down', 'Move down'],
            ['.fa-eye', 'Toggle password visibility'],
            ['.fa-sync-alt, .fa-random', 'Generate a new value'],
            ['.fa-rotate, .fa-arrows-rotate, .fa-refresh', 'Refresh'],
            ['.fa-plus, .fa-add', 'Add'],
            ['.fa-key', 'Manage credentials'],
            ['.fa-times, .fa-xmark', 'Remove'],
            ['.fa-check', 'Confirm']
        ];
        const action = actions.find(([selector]) => button.querySelector(selector));
        const label = button.getAttribute('title') || (action && action[1]);
        if (!label) {
            return;
        }
        const row = button.closest('tr');
        const name = row && row.cells[0] ? row.cells[0].textContent.trim() : '';
        button.setAttribute('aria-label', name ? `${label}: ${name}` : label);
        button.setAttribute('title', label);
        button.classList.add('btn-icon');
        if (label === 'Delete' && button.classList.contains('btn-secondary')) {
            button.classList.replace('btn-secondary', 'btn-outline-danger');
        }
        button.querySelectorAll('i').forEach(function (icon) {
            icon.setAttribute('aria-hidden', 'true');
        });
    }

    /** @brief Apply Bootstrap switch styling without replacing the native checkbox. */
    function enhanceSwitch(field) {
        field.classList.add('form-check-input');
        field.setAttribute('role', 'switch');
        if (!field.closest('.form-switch')) {
            const wrapper = document.createElement('span');
            wrapper.className = 'form-check form-switch portal-switch';
            field.before(wrapper);
            wrapper.append(field);
        }
    }

    /** @brief Unify boolean controls and name older fields from their table labels. */
    function enhanceField(field) {
        if (field.type === 'checkbox') {
            enhanceSwitch(field);
        }
        if (field.type === 'hidden' || field.labels?.length ||
            field.hasAttribute('aria-label') || field.hasAttribute('aria-labelledby')) {
            return;
        }
        const cell = field.closest('td');
        if (!cell) {
            return;
        }
        const ownText = Array.from(cell.childNodes)
            .filter(function (node) { return node.nodeType === Node.TEXT_NODE; })
            .map(function (node) { return node.textContent; }).join(' ').trim();
        const previousText = cell.previousElementSibling?.textContent.trim();
        const label = (ownText || previousText || '').replace(/[:\s]+$/, '');
        if (label) {
            field.setAttribute('aria-label', label);
        }
    }

    /** @brief Enhance only newly inserted elements, including asynchronous table rows. */
    function enhanceContent(root) {
        if (!(root instanceof Element)) {
            return;
        }
        if (root.matches('table.table')) {
            enhanceTable(root);
        }
        root.querySelectorAll('table.table').forEach(enhanceTable);
        if (root.matches('button, a.btn')) {
            enhanceButton(root);
        }
        root.querySelectorAll('button, a.btn').forEach(enhanceButton);
        if (root.matches('input, select, textarea')) {
            enhanceField(root);
        }
        root.querySelectorAll('input, select, textarea').forEach(enhanceField);
        root.querySelectorAll('.modal-dialog').forEach(function (dialog) {
            dialog.classList.add('modal-dialog-scrollable');
        });
        root.querySelectorAll('.modal').forEach(function (modal) {
            const title = modal.querySelector('.modal-title');
            if (title && !modal.hasAttribute('aria-labelledby')) {
                title.id = title.id || `${modal.id}-title`;
                modal.setAttribute('aria-labelledby', title.id);
            }
        });
    }

    /** @brief Mark the current route independently of page-specific inline styling. */
    function updateNavigation() {
        const route = window.location.pathname.replace(/\/$/, '').replace(/\.html$/, '');
        const path = route === '' || route === '/index' ? '/' : route;
        const eyebrow = document.querySelector('.page-eyebrow');
        document.querySelectorAll('#menux a').forEach(function (link) {
            const active = link.getAttribute('href') === path;
            link.classList.toggle('active', active);
            if (active) {
                link.setAttribute('aria-current', 'page');
                const section = link.closest('[data-navigation-section]');
                if (section && eyebrow) {
                    eyebrow.textContent = section.dataset.navigationSection;
                }
            } else {
                link.removeAttribute('aria-current');
            }
        });
        const title = document.getElementById('apptitle');
        if (title) {
            document.title = `${title.textContent.trim()} · uFastAuthD3`;
        }
    }

    configureTables();

    // Successful refreshes clear a previous failure without resetting filters or paging.
    $(document).on('xhr.dt', function (event, settings, json) {
        if (json && settings.nTableWrapper) {
            const feedback = settings.nTableWrapper.querySelector('.table-error');
            if (feedback) {
                feedback.remove();
            }
        }
    });

    // Bootstrap adjusts tables after a previously hidden modal or tab becomes visible.
    $(document).on('shown.bs.modal shown.bs.tab', function () {
        if (window.DataTable) {
            DataTable.tables({visible: true, api: true}).columns.adjust();
        }
    });

    $(function () {
        updateNavigation();
        enhanceContent(document.body);
        const observer = new MutationObserver(function (mutations) {
            mutations.forEach(function (mutation) {
                mutation.addedNodes.forEach(enhanceContent);
            });
        });
        observer.observe(document.body, {childList: true, subtree: true});
    });
}());
