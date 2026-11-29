/** @brief Show safe, accessible feedback; keep errors visible until dismissed. */
function showTextToast(textMessage, type) {
    const isError = type === 'error';
    const toastTitle = isError ? 'Something went wrong' : 'Changes saved';
    const toast = $(`
          <div class="toast ${isError ? 'toast-error' : ''}" role="${isError ? 'alert' : 'status'}" aria-live="${isError ? 'assertive' : 'polite'}" aria-atomic="true">
            <div class="toast-header">
                <i class="fa-solid ${isError ? 'fa-circle-exclamation text-danger' : 'fa-circle-check text-success'} me-2" aria-hidden="true"></i>
                <strong class="me-auto">${toastTitle}</strong>
              <button type="button" class="btn-close" data-bs-dismiss="toast" aria-label="Dismiss notification"></button>
            </div>
            <div class="toast-body"></div>
          </div>
        `);

    // Use a text node so server messages and account names never become HTML.
    toast.find('.toast-body').text(String(textMessage));
    $('.toast-container').append(toast);
    const bsToast = new bootstrap.Toast(toast[0], {autohide: !isError, delay: 5000});
    let closing = false;
    // Hover and dismissal can overlap the hide animation; allow only one disposal callback.
    toast.on('hide.bs.toast', function (event) {
        if (closing) {
            event.preventDefault();
            return;
        }
        closing = true;
    });
    toast.one('hidden.bs.toast', function () {
        bsToast.dispose();
        toast.remove();
    });
    bsToast.show();
}

/** @brief Announce a completed operation without interrupting the current task. */
function showTextToastSuccess(textMessage) {
    showTextToast(textMessage, 'success');
}

/** @brief Announce a failure and allow the user time to read the message. */
function showTextToastError(textMessage) {
    showTextToast(textMessage, 'error');
}

/** @brief Confirm an action using trusted application HTML and Bootstrap's modal lifecycle. */
function showYesNoHTMLDialog(htmlMessage, yesCallback, noCallback = null) {
    const dialog = $(`
        <div class="modal fade" id="yesNoDialog" tabindex="-1" aria-labelledby="yesNoLabel" aria-hidden="true">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title" id="yesNoLabel">Confirm Action</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                    </div>
                    <div class="modal-body">
                        ${htmlMessage}
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
                        <button type="button" class="btn btn-primary" id="confirmYes">Confirm</button>
                    </div>
                </div>
            </div>
        </div>
    `);

    $('body').append(dialog);
    const bsDialog = new bootstrap.Modal(dialog[0]);

    dialog.on('click', '#confirmYes', function () {
        this.disabled = true;
        yesCallback(true);
        bsDialog.hide();
    });

    dialog.on('click', '.btn-secondary[data-bs-dismiss="modal"]', function () {
        if (noCallback !== null) {
            noCallback(false);
        }
        bsDialog.hide();
    });

    dialog.on('hidden.bs.modal', function () {
        bsDialog.dispose();
        $(this).remove();
    });

    bsDialog.show();
}
