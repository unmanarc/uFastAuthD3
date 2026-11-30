/** @file Account field group configuration and assignment selectors. */
(function () {
    'use strict';
    let readVersion = 0;

    /** @brief Update groups and the field selector without losing its current assignment. */
    window.loadAccountFieldGroups = function (selectedName) {
        const version = ++readVersion;
        const select = document.getElementById('fieldGroupName');
        const selection = selectedName ?? select.value;
        select.disabled = true;
        document.getElementById('modalCreateAccountFieldSubmit').disabled = true;
        return $.ajax({
            url: '/api/v1/listAccountDetailFieldGroups',
            type: 'GET',
            success: function (groups) {
                if (version !== readVersion) {
                    return;
                }
                select.replaceChildren();
                groups.forEach(function (group) {
                    select.add(new Option(group.groupName, group.groupName));
                });
                // Keep a concurrently removed assignment visible until the admin selects a replacement.
                if (selection && !groups.some(group => group.groupName === selection)) {
                    select.add(new Option(selection, selection));
                }
                select.value = selection || groups[0]?.groupName || '';
                const available = groups.length > 0;
                select.disabled = !available;
                document.getElementById('modalCreateAccountFieldSubmit').disabled = !available;
                renderGroups(groups);
            },
            error: function (xhr, status, error) {
                if (version === readVersion) {
                    document.getElementById('accountFieldGroupsList').textContent = 'Unable to load groups. Close and reopen this dialog to try again.';
                    commonFunctionError(xhr, status, error);
                }
            }
        });
    };

    /** @brief Save one group mutation and refresh field labels and available assignments. */
    function saveGroup(endpoint, method, data, button, complete) {
        // Prevent overlapping rename/delete operations on the same group while a write is pending.
        const controls = button.form.querySelectorAll('input, button');
        const disabled = Array.from(controls, control => control.disabled);
        controls.forEach(function (control) { control.disabled = true; });
        $.ajax({
            url: '/api/v1/' + endpoint,
            type: method,
            contentType: 'application/json',
            data: JSON.stringify(data),
            success: function () {
                if (complete) {
                    complete();
                }
                loadAccountFieldGroups();
                loadAccountFieldDirectory();
                showTextToastSuccess('Account field groups updated.');
            },
            error: commonFunctionError,
            complete: function () {
                controls.forEach(function (control, index) { control.disabled = disabled[index]; });
            }
        });
    }

    /** @brief Build group controls using text nodes, allowing names to contain Unicode and markup characters safely. */
    function renderGroups(groups) {
        const list = document.getElementById('accountFieldGroupsList');
        list.replaceChildren();
        if (groups.length === 0) {
            list.textContent = 'No groups yet.';
        }
        groups.forEach(function (group, index) {
            const name = group.groupName;
            const row = document.createElement('form');
            row.className = 'd-flex flex-wrap gap-2 mb-3';
            const input = document.createElement('input');
            input.className = 'form-control flex-grow-1 w-auto';
            input.value = name;
            input.maxLength = 256;
            input.required = true;
            input.setAttribute('aria-label', 'Group name: ' + name);
            const rename = document.createElement('button');
            rename.type = 'submit';
            rename.className = 'btn btn-outline-primary';
            rename.textContent = 'Rename';
            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'btn btn-outline-danger';
            remove.textContent = 'Delete';
            remove.disabled = group.fieldCount > 0;
            remove.title = group.fieldCount > 0 ? 'Move all fields to another group before deleting this group.' : 'Delete empty group';
            row.addEventListener('submit', function (event) {
                event.preventDefault();
                saveGroup('renameAccountDetailFieldGroup', 'PUT', {groupName: name, newName: input.value.trim()}, rename);
            });
            remove.addEventListener('click', function () {
                if (confirm('Delete group "' + name + '"? Only empty groups can be deleted.')) {
                    saveGroup('removeAccountDetailFieldGroup', 'DELETE', {groupName: name}, remove);
                }
            });
            const up = document.createElement('button');
            up.type = 'button';
            up.className = 'btn btn-outline-secondary';
            up.textContent = '↑';
            up.setAttribute('aria-label', 'Move up: ' + name);
            up.title = 'Move group up';
            up.disabled = index === 0;
            const down = document.createElement('button');
            down.type = 'button';
            down.className = 'btn btn-outline-secondary';
            down.textContent = '↓';
            down.setAttribute('aria-label', 'Move down: ' + name);
            down.title = 'Move group down';
            down.disabled = index === groups.length - 1;
            up.addEventListener('click', function () {
                saveGroup('moveAccountDetailFieldGroup', 'PATCH', {groupName: name, direction: 'up'}, up);
            });
            down.addEventListener('click', function () {
                saveGroup('moveAccountDetailFieldGroup', 'PATCH', {groupName: name, direction: 'down'}, down);
            });
            row.append(input, up, down, rename, remove);
            list.append(row);
        });
    }

    document.getElementById('createAccountFieldGroupForm').addEventListener('submit', function (event) {
        event.preventDefault();
        const input = document.getElementById('newFieldGroupName');
        saveGroup('createAccountDetailFieldGroup', 'POST', {groupName: input.value.trim()}, this.querySelector('button'), function () {
            input.value = '';
        });
    });
}());
