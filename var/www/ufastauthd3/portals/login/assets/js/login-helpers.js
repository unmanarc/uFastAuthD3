// ============================================================
// Login Helpers - Utility functions
// ============================================================

/** @brief Put routine entry guidance in its field instead of duplicating it in the status region. */
function setFieldPrompt(fieldId, text) {
    document.getElementById(fieldId).placeholder = text;
    updateTextMessage('');
}

/** @brief Announce authentication progress and distinguish errors visually. */
function updateTextMessage(text) {
    $("#message").text(text).toggleClass("is-error", /^error[:\s]/i.test(text));
}

/** @brief Keep failed authentication visible in the sign-in feedback region. */
function showError(error) {
    updateTextMessage(`${error}`);
    $("#message").addClass("is-error");
}

/** @brief Present a credential failure with its server-provided explanation. */
function showErrorWithDetails(error, message) {
    showError(`${error}: ${message}`);
}

/** @brief Explain network failures even when no JSON response is available. */
function showErrorWithXHR(xhr, status, error) {
    const message = xhr.responseJSON?.message || "Unable to connect. Please try again.";
    showErrorWithDetails(error || "Sign-in failed", message);
}

/** @brief Submit the authentication result using a browser navigation form. */
function createAndSubmitRedirectForm(actionUrl, data, method = 'POST') {
    const form = document.createElement('form');
    form.method = method;
    form.action = actionUrl;
    Object.entries(data).forEach(([name, value]) => {
        const input = document.createElement('input');
        input.type = 'hidden';
        input.name = name;
        input.value = value;
        form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
}
