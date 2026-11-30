/** @file Review and confirm pending accounts without modifying their other flags. */
'use strict';

(() => {
    document.getElementById('apptitle').textContent = 'Unconfirmed accounts';
    document.getElementById('pageDescription').textContent = 'Review accounts awaiting confirmation and approve them individually or in batches.';
    const selected = new Set();
    const bulk = document.getElementById('confirmSelectedAccounts');
    const status = document.getElementById('confirmationStatus');
    const table = new DataTable('#unconfirmedAccountsTable', {
        ajax: {url: '/api/v1/searchAccounts', type: 'GET', data: data => JSON.stringify({...data, unconfirmedOnly: true})},
        serverSide: true,
        processing: true,
        order: [[2, 'asc']],
        columns: [
            {data: null, orderable: false, searchable: false, render: () => '<input type="checkbox" class="pending-selection" aria-label="Select account">'},
            {data: 'displayName', render: DataTable.render.text()},
            {data: 'creation', render: value => value ? new Date(value * 1000).toLocaleString() : 'Unknown'},
            {data: null, orderable: false, searchable: false, render: () => '<button type="button" class="btn btn-primary btn-sm confirm-pending">Confirm account</button>'}
        ]
    });

    /** @brief Clear page-local selections whenever the server returns a fresh page. */
    function clearSelection() {
        selected.clear();
        bulk.disabled = true;
        document.getElementById('selectPendingAccounts').checked = false;
    }
    table.on('draw', clearSelection);

    /** @brief Confirm a bounded selection and preserve errors while refreshing the pending queue. */
    async function confirmAccounts(accounts) {
        bulk.disabled = true;
        $('#unconfirmedAccountsTable :input').prop('disabled', true);
        let completed = 0;
        try {
            for (const accountUUID of accounts) {
                await $.ajax({url: '/api/v1/confirmAccount', type: 'POST', contentType: 'application/json', data: JSON.stringify({accountUUID})});
                ++completed;
            }
            status.textContent = completed + (completed === 1 ? ' account confirmed.' : ' accounts confirmed.');
        } catch (error) {
            status.textContent = completed + ' accounts confirmed. ' + (error.responseJSON?.message || 'Confirmation failed. Please try again.');
        } finally {
            $('#unconfirmedAccountsTable :input').prop('disabled', false);
            clearSelection();
            table.ajax.reload(null, false);
        }
    }
    $('#unconfirmedAccountsTable tbody').on('change', '.pending-selection', function () {
        const account = table.row(this.closest('tr')).data().accountUUID;
        if (this.checked) {
            selected.add(account);
        } else {
            selected.delete(account);
        }
        bulk.disabled = selected.size === 0;
    });
    $('#unconfirmedAccountsTable tbody').on('click', '.confirm-pending', function () {
        confirmAccounts([table.row(this.closest('tr')).data().accountUUID]);
    });
    document.getElementById('selectPendingAccounts').addEventListener('change', event => {
        document.querySelectorAll('#unconfirmedAccountsTable .pending-selection').forEach(input => {
            input.checked = event.target.checked;
            input.dispatchEvent(new Event('change', {bubbles: true}));
        });
    });
    bulk.addEventListener('click', () => { confirmAccounts([...selected]); });
})();
