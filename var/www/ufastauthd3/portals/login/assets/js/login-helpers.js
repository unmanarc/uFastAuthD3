// ============================================================
// Login Helpers - Utility functions
// ============================================================

/**
 * @brief Apply the server's login-identifier validators to the HTML input before enabling login.
 * @param {string[]} patterns Regular expressions for the usable login fields; empty strings allow any nonempty identifier.
 * @returns {boolean} Whether the validator configuration can be enforced by the browser.
 */
function configureLoginIdentifierValidation(patterns) {
    const input = document.getElementById('username');
    if (!Array.isArray(patterns) || patterns.length === 0 || !patterns.every(pattern => typeof pattern === 'string')) {
        return false;
    }
    // HTML patterns require a full match. An empty field validator means no character restriction.
    const pattern = patterns.map(value => '(?:' + (value || '[\\s\\S]+') + ')').join('|');
    try {
        // Invalid HTML patterns are otherwise ignored by browsers, so reject them explicitly.
        new RegExp(pattern, 'v');
    } catch (error) {
        return false;
    }
    input.pattern = pattern;
    input.title = 'Enter a valid username or login identifier.';
    return true;
}

/**
 * @brief Include the submitted account in the sign-in heading, or restore its initial prompt.
 * @param {string} username The submitted login identifier, or an empty string to reset it.
 */
function setLoginAccount(username) {
    // Treat identifiers as literal text; the static bdi element isolates text direction.
    document.getElementById('loginAccountName').textContent = username;
    document.getElementById('loginAccountIdentity').hidden = !username;
    document.getElementById('loginHeadingPrompt').textContent = username ? 'Sign in as' : 'Sign in to your account';
}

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
