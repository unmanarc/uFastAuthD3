
// ============================================================
// HashFunction enum (matches backend)
// ============================================================
var HashFunction = {
    FN_NOTFOUND: 500,
    FN_PLAIN: 0,
    FN_SHA256: 1,
    FN_SHA512: 2,
    FN_SSHA256: 3,
    FN_SSHA512: 4,
    FN_GAUTHTIME: 5,
    FN_PIN: 6
};

/**
 * Get human-readable name for the hash function
 */
function formatFunctionName(fn) {
    switch (fn) {
        case 0: return 'Plain Text';
        case 1: return 'SHA-256';
        case 2: return 'SHA-512';
        case 3: return 'SSHA-256';
        case 4: return 'SSHA-512';
        case 5: return 'Time-based OTP Token (TOTP)';
        case 6: return 'PIN';
        default: return 'Unknown';
    }
}

function generateRandomSalt() {
    var crypto = window.crypto || window.msCrypto;
    var bytes = new Uint8Array(4);
    crypto.getRandomValues(bytes);
    var hex = '';
    for (var i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex.toUpperCase();
}

/**
 * Calcula el hash replicando exactamente la lógica de C++:
 * Hash(password_bytes + salt_bytes)
 */
function computePasswordHash(password, passwordFunction, existingSalt = null) {
    var result = {
        hash: '',
        ssalt: 'FFFFFFFF'
    };

    // Helper: convierte un string a cadena hex (bytes UTF-8).
    // Para contraseñas ASCII (como "abc123") coincide exactamente con C++ std::string.
    function strToHex(str) {
        if (typeof TextEncoder !== 'undefined') {
            var bytes = new TextEncoder().encode(str); // Uint8Array
            var hex = '';
            for (var i = 0; i < bytes.length; i++) {
                var b = bytes[i];
                hex += (b < 16 ? '0' : '') + b.toString(16);
            }
            return hex.toUpperCase();
        } else {
            // Fallback para entornos muy antiguos (ASCII puro)
            var hex = '';
            for (var i = 0; i < str.length; i++) {
                var b = str.charCodeAt(i);
                hex += (b < 16 ? '0' : '') + b.toString(16);
            }
            return hex.toUpperCase();
        }
    }

    switch (passwordFunction) {
        case HashFunction.FN_SHA256:
        case HashFunction.FN_SHA512:
            var algo = passwordFunction === HashFunction.FN_SHA256 ? 'SHA-256' : 'SHA-512';
            var sha = new jsSHA(algo, 'TEXT');
            sha.update(password);
            result.hash = sha.getHash('HEX').toUpperCase();
            result.ssalt = 'FFFFFFFF';
            break;

        case HashFunction.FN_SSHA256:
        case HashFunction.FN_SSHA512:
            var sAlgo = passwordFunction === HashFunction.FN_SSHA256 ? 'SHA-256' : 'SHA-512';

            // Validar que sea exactamente 8 caracteres hexadecimales (4 bytes)
            var saltHex = (existingSalt && /^[0-9A-Fa-f]{8}$/.test(existingSalt))
                ? existingSalt.toUpperCase()
                : generateRandomSalt();
            result.ssalt = saltHex;

            var combinedHex = strToHex(password) + saltHex;
            var ssha = new jsSHA(sAlgo, 'HEX');
            ssha.update(combinedHex);
            result.hash = ssha.getHash('HEX').toUpperCase();
            break;

        // PIN derivation requires the server secret and immutable UUID.
        case HashFunction.FN_PIN:
            if (window.location.protocol !== 'https:') {
                return result;
            }
        case HashFunction.FN_PLAIN:
            result.hash = password;
            result.ssalt = 'FFFFFFFF';
            break;

        default:
            throw new Error('Unsupported password function: ' + passwordFunction);
    }
    return result;
}



// ============================================================
// Helper Functions
// ============================================================

/**
 * Check if the function is a password-type function (0-4)
 */
function isFunctionPassword(fn) {
    return (fn >= 0 && fn <= 4) || fn === 6;
}

/**
 * Check if the function is a TOTP/OTP function (5)
 */
function isFunctionOTP(fn) {
    return fn === 5;
}

/**
 * Get FontAwesome icon for the credential type
 */
function getCredentialIcon(fn) {
    if (isFunctionOTP(fn)) {
        return '<i class="fa-solid fa-clock text-success"></i>';
    }
    return '<i class="fa-solid fa-lock text-primary"></i>';
}

// ============================================================
// Common Passwords List (Client-Side Validation)
// ============================================================
var COMMON_PASSWORDS = [
    'password', '123456', '123456789', '12345678', '12345',
    'qwerty', 'abc123', 'monkey', '1234567', 'letmein',
    'trustno1', 'dragon', 'baseball', 'iloveyou', 'master',
    'sunshine', 'ashley', 'bailey', 'shadow', '123123',
    '654321', 'superman', 'qazwsx', 'michael', 'football',
    'password1', 'password123', '1234', '1234567890', '111111',
    '12345678910', '000000', '123456789a', 'admin', 'admin123',
    'welcome', 'welcome1', 'login', 'passw0rd', 'starwars',
    'solo', 'mustang', 'matrix', 'princess', 'flower',
    'hannah', 'amateur', 'jordan', 'hunter', 'freedom',
    'computer', 'batman', 'pepper', 'whatever', 'summer',
    'corvette', 'jessica', 'hardcore', 'ginger', 'secret',
    'test', 'test123', 'guest', 'changeme', 'please'
];

/**
 * Set for O(1) common-password lookup (case-insensitive).
 * Built once at module load for fast repeated checks.
 */
var COMMON_PASSWORDS_SET = (function() {
    var set = {};
    for (var i = 0; i < COMMON_PASSWORDS.length; i++) {
        set[COMMON_PASSWORDS[i].toLowerCase()] = true;
    }
    return set;
})();

// ============================================================
// Password Strength Validation (Client-Side)
// ============================================================

/**
 * Validate password against strength rules JSON.
 * Returns an object with:
 *   - valid: boolean
 *   - checks: array of { id, label, passed, failed }
 */
function validatePasswordAgainstStrength(currentPassword, password, rules, userLogins) {
    var checks = [];

    if (!rules || !rules.enabled) {
        return { valid: true, checks: checks };
    }

    // 1. Min Length
    if (rules.minLength > 0) {
        var passed = password.length >= rules.minLength;
        checks.push({
            id: 'minLength',
            label: 'At least ' + rules.minLength + ' characters',
            passed: passed
        });
    }

    // 2. Max Length
    if (rules.maxLength > 0) {
        var passed = password.length <= rules.maxLength;
        checks.push({
            id: 'maxLength',
            label: 'At most ' + rules.maxLength + ' characters',
            passed: passed
        });
    }

    // 3. Uppercase
    if (rules.requireUppercase && rules.minUppercase > 0) {
        var count = (password.match(/[A-Z]/g) || []).length;
        var passed = count >= rules.minUppercase;
        checks.push({
            id: 'uppercase',
            label: 'At least ' + rules.minUppercase + ' uppercase letter(s)',
            passed: passed
        });
    }

    // 4. Lowercase
    if (rules.requireLowercase && rules.minLowercase > 0) {
        var count = (password.match(/[a-z]/g) || []).length;
        var passed = count >= rules.minLowercase;
        checks.push({
            id: 'lowercase',
            label: 'At least ' + rules.minLowercase + ' lowercase letter(s)',
            passed: passed
        });
    }

    // 5. Digits
    if (rules.requireDigits && rules.minDigits > 0) {
        var count = (password.match(/[0-9]/g) || []).length;
        var passed = count >= rules.minDigits;
        checks.push({
            id: 'digits',
            label: 'At least ' + rules.minDigits + ' digit(s)',
            passed: passed
        });
    }

    // 6. Special Characters
    if (rules.requireSpecial && rules.minSpecial > 0 && rules.specialCharacters) {
        var escaped = rules.specialCharacters.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&');
        var regex = new RegExp('[' + escaped + ']');
        var count = (password.match(regex) || []).length;
        var passed = count >= rules.minSpecial;
        checks.push({
            id: 'special',
            label: 'At least ' + rules.minSpecial + ' special character(s)',
            passed: passed
        });
    }

    // 7. Max Consecutive same character
    if (rules.maxConsecutiveChars > 0) {
        var maxCons = 1;
        var current = 1;
        for (var i = 1; i < password.length; i++) {
            if (password[i] === password[i - 1]) {
                current++;
                if (current > maxCons) maxCons = current;
            } else {
                current = 1;
            }
        }
        var passed = maxCons <= rules.maxConsecutiveChars;
        checks.push({
            id: 'consecutive',
            label: 'Max ' + rules.maxConsecutiveChars + ' same character(s) in a row',
            passed: passed
        });
    }

    // 8. Min Unique characters
    if (rules.minUniqueChars > 0) {
        var unique = new Set(password).size;
        var passed = unique >= rules.minUniqueChars;
        checks.push({
            id: 'unique',
            label: 'At least ' + rules.minUniqueChars + ' unique character(s)',
            passed: passed
        });
    }

    // 9. Max Same Character Percentage
    if (rules.maxSameCharPercentage > 0 && rules.maxSameCharPercentage < 100 && password.length > 0) {
        var freq = {};
        for (var i = 0; i < password.length; i++) {
            freq[password[i]] = (freq[password[i]] || 0) + 1;
        }
        var maxFreq = 0;
        for (var ch in freq) {
            if (freq[ch] > maxFreq) maxFreq = freq[ch];
        }
        var pct = (maxFreq / password.length) * 100;
        var passed = pct <= rules.maxSameCharPercentage;
        checks.push({
            id: 'samePercent',
            label: 'Max ' + rules.maxSameCharPercentage + '% same character',
            passed: passed
        });
    }

    // Must differ from current password (always validated if _currentPassword is provided)
    if (currentPassword && password.length > 0) {
        var passed = password !== currentPassword;
        checks.push({
            id: 'sameAsCurrent',
            label: 'Must differ from current password',
            passed: passed
        });
    }

    // 10. Disallow Sequential (abc, 123, xyz, 321)
    if (rules.disallowSequential && rules.maxSequentialCount > 0) {
        var seqLen = rules.maxSequentialCount;
        var hasSequential = false;
        var lower = password.toLowerCase();
        for (var i = 0; i <= lower.length - seqLen; i++) {
            var isAsc = true;
            var isDesc = true;
            for (var j = 1; j < seqLen; j++) {
                if (lower.charCodeAt(i + j) !== lower.charCodeAt(i + j - 1) + 1) isAsc = false;
                if (lower.charCodeAt(i + j) !== lower.charCodeAt(i + j - 1) - 1) isDesc = false;
            }
            if (isAsc || isDesc) {
                hasSequential = true;
                break;
            }
        }
        var passed = !hasSequential;
        checks.push({
            id: 'sequential',
            label: 'No sequential patterns (min ' + seqLen + ')',
            passed: passed
        });
    }

    // 11. Disallow Username (check against all user login identifiers)
    if (rules.disallowUsername && userLogins && userLogins.length > 0 && password.length > 0) {
        var passLower = password.toLowerCase();
        var passed = true;
        for (var i = 0; i < userLogins.length; i++) {
            if (passLower.indexOf(userLogins[i].toLowerCase()) !== -1) {
                passed = false;
                break;
            }
        }
        checks.push({
            id: 'username',
            label: 'Must not contain username',
            passed: passed
        });
    }

    // 12. Disallow Common Passwords
    if (rules.disallowCommonPasswords && password.length > 0) {
        var passed = !COMMON_PASSWORDS_SET[password.toLowerCase()];
        checks.push({
            id: 'commonPassword',
            label: 'Must not be a commonly used password',
            passed: passed
        });
    }

    // Overall validity
    var valid = true;
    for (var i = 0; i < checks.length; i++) {
        if (!checks[i].passed) {
            valid = false;
            break;
        }
    }

    return { valid: valid, checks: checks };
}

/**
 * Check if all strength requirements are met from a validation result.
 * Logs detailed explanation to console when requirements are not met.
 * @param {Object} result - result from validatePasswordAgainstStrength
 * @returns {boolean}
 */
function allStrengthRequirementsMet(result) {
    if (!result || !result.checks || result.checks.length === 0) return true;

    if (result.valid) {
        return true;
    }

    // Collect failed requirements
    var failedChecks = result.checks.filter(function(c) { return !c.passed; });

    // Log detailed explanation
    console.log('⚠️  The password does not meet the following strength requirements:');
    for (var i = 0; i < failedChecks.length; i++) {
        console.log('   • ' + failedChecks[i].label);
    }

    return false;
}

/**
 * Render strength checklist UI into a container element.
 * Updates checkmarks/crosses and enables/disables the submit button.
 *
 * @param {Object} result - result from validatePasswordAgainstStrength
 * @param {string} containerId - HTML element id to inject checklist
 * @param {string} buttonId - ID of the submit button to enable/disable
 * @param {boolean} [compactMode=false] - If true, only render failed checks
 */
function renderStrengthChecklist(result, containerId, buttonId, compactMode) {
    var $container = $('#' + containerId);
    $container.empty();
    compactMode = compactMode || false;

    if (!result || result.checks.length === 0) {
        $container.addClass('d-none');
        if (buttonId) $('#' + buttonId).prop('disabled', false);
        return;
    }

    // In compact mode, filter to only failed checks
    var checksToShow = compactMode
        ? result.checks.filter(function(c) { return !c.passed; })
        : result.checks;

    // If compact mode and all checks pass, hide container
    if (compactMode && checksToShow.length === 0) {
        $container.addClass('d-none');
        if (buttonId) $('#' + buttonId).prop('disabled', false);
        return;
    }

    $container.removeClass('d-none');

    var html = '<div class="mb-2 fw-semibold small"><i class="fa-solid fa-shield-halved"></i> Password Requirements</div>';
    html += '<ul class="list-unstyled mb-0 small">';

    for (var i = 0; i < checksToShow.length; i++) {
        var c = checksToShow[i];
        var iconClass = c.passed ? 'text-success' : 'text-muted';
        var icon = c.passed ? 'fa-circle-check' : 'fa-circle';
        var itemClass = c.passed ? 'text-success' : 'text-muted';

        html += '<li class="' + itemClass + ' mb-1">';
        html += '<i class="fa-solid ' + icon + ' ' + iconClass + ' me-1"></i> ';
        html += c.label;
        html += '</li>';
    }

    html += '</ul>';

    $container.html(html);

    // Enable/disable submit button
    if (buttonId) {
        $('#' + buttonId).prop('disabled', !result.valid);
    }
}

/** @brief Sample a bounded integer without modulo bias. */
function pinRandomBelow(bound, cryptoSource = globalThis.crypto) {
    const limit = Math.floor(0x100000000 / bound) * bound;
    const bytes = new Uint32Array(1);
    do {
        cryptoSource.getRandomValues(bytes);
    } while (bytes[0] >= limit);
    return bytes[0] % bound;
}

/** @brief Return a fresh unbiased Fisher-Yates digit permutation. */
function pinPermutation(cryptoSource = globalThis.crypto) {
    const digits = Array.from({length: 10}, (_, i) => String(i));
    for (let i = 9; i > 0; --i) {
        const j = pinRandomBelow(i + 1, cryptoSource);
        [digits[i], digits[j]] = [digits[j], digits[i]];
    }
    return digits;
}

/** @brief Accessible PIN entry with memory-only input and explicit lifetime cleanup. */
function mountPINPad(container, options, submit) {
    let pin = '';
    let expired = false;
    let destroyed = false;
    const deadline = Date.now() + (options.lifetimeMs || 60000);
    container.replaceChildren();
    container.classList.add('pin-pad');
    const title = document.createElement('h2');
    title.className = 'pin-pad__title';
    title.textContent = options.title || 'Enter your PIN';
    title.hidden = options.hideTitle === true;
    const status = document.createElement('output');
    status.className = 'pin-pad__status';
    status.setAttribute('aria-live', 'polite');
    const count = document.createElement('span');
    count.className = 'pin-pad__count';
    const grid = document.createElement('div');
    grid.className = 'pin-pad__grid';
    container.append(title, status, count, grid);
    let submitButton;
    let clearButton;
    let backspaceButton;
    /** @brief Update dot indicators without exposing the entered digits in the DOM. */
    function render() {
        status.replaceChildren();
        status.setAttribute('aria-label', pin.length + ' digits entered');
        const visibleDots = Math.min(12, Math.max(options.pinMinLength, pin.length));
        for (let i = 0; i < visibleDots; ++i) {
            const dot = document.createElement('span');
            dot.className = 'pin-pad__dot' + (i < pin.length ? ' pin-pad__dot--filled' : '');
            dot.setAttribute('aria-hidden', 'true');
            status.append(dot);
        }
        count.hidden = pin.length <= 12;
        count.textContent = pin.length > 12 ? pin.length + ' digits entered' : '';
        if (submitButton) {
            submitButton.disabled = expired || pin.length < options.pinMinLength;
            clearButton.disabled = expired || pin.length === 0;
            backspaceButton.disabled = expired || pin.length === 0;
        }
    }
    /** @brief Erase input after submission, cancellation or timeout. */
    function clear() {
        pin = '';
        render();
    }
    /** @brief Enforce elapsed time even when background-tab throttling delays the timer. */
    function checkExpiration() {
        if (!expired && Date.now() >= deadline) {
            expire();
        }
    }
    /** @brief Handle both pointer and keyboard actions. */
    function action(value) {
        if (destroyed) {
            return;
        }
        // Cancellation must remain available after the entry deadline.
        if (value === 'Cancel') {
            destroy();
            if (options.onCancel) {
                options.onCancel();
            }
            return;
        }
        checkExpiration();
        if (expired) {
            return;
        }
        if (/^[0-9]$/.test(value) && pin.length < options.pinMaxLength) {
            pin += value;
        } else if (value === 'Backspace') {
            pin = pin.slice(0, -1);
        } else if (value === 'Clear' || value === 'Escape') {
            clear();
        } else if (value === 'Submit' || value === 'Enter') {
            if (pin.length >= options.pinMinLength) {
                const valueToSubmit = pin;
                clear();
                submit(valueToSubmit);
            }
        }
        if (!expired) {
            render();
        }
    }
    /** @brief Create a keyboard-accessible action with a stable semantic identifier. */
    function button(value, label, className) {
        const control = document.createElement('button');
        control.type = 'button';
        control.className = className;
        control.textContent = label;
        control.setAttribute('data-pin-action', value);
        control.setAttribute('aria-label', /^[0-9]$/.test(value) ? 'Digit ' + value : value);
        control.onclick = () => action(value);
        return control;
    }
    const digits = options.scrambledKeypad === false ? Array.from({length: 10}, (_, i) => String(i)) : pinPermutation();
    for (const digit of digits.slice(0, 9)) {
        grid.append(button(digit, digit, 'pin-pad__digit'));
    }
    clearButton = button('Clear', 'Clear', 'pin-pad__clear');
    backspaceButton = button('Backspace', '', 'pin-pad__delete');
    backspaceButton.title = 'Backspace';
    // Static SVG keeps the delete action independent of the portal icon font.
    backspaceButton.innerHTML = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6"/></svg>';
    grid.append(clearButton, button(digits[9], digits[9], 'pin-pad__digit'), backspaceButton);
    submitButton = button('Submit', options.submitLabel || 'Authenticate', 'pin-pad__submit');
    submitButton.setAttribute('aria-label', options.submitLabel || 'Authenticate');
    container.append(submitButton, button('Cancel', 'Cancel', 'pin-pad__cancel'));
    container.onkeydown = event => {
        // Native Enter/Space activates focused buttons. Physical digit keys enter their digit.
        if (/^[0-9]$/.test(event.key) || ['Backspace', 'Escape'].includes(event.key)) {
            event.preventDefault();
            action(event.key);
        }
    };
    /** @brief Discard expired input once and retain a cancellation action. */
    function expire() {
        if (expired) {
            return;
        }
        expired = true;
        clearTimeout(timer);
        window.removeEventListener('focus', checkExpiration);
        clear();
        container.replaceChildren();
        title.hidden = false;
        title.textContent = 'PIN entry expired';
        status.className = 'pin-pad__message';
        status.textContent = 'Start again to continue.';
        status.setAttribute('aria-label', 'PIN entry expired. Start again to continue.');
        const cancel = button('Cancel', options.expiredCancelLabel || 'Cancel', 'pin-pad__cancel');
        cancel.setAttribute('aria-label', cancel.textContent);
        container.append(title, status, cancel);
        if (options.onExpire) {
            options.onExpire();
        }
    }
    const timer = setTimeout(expire, Math.max(1, deadline - Date.now()));
    /** @brief Remove sensitive state and handlers when leaving this challenge. */
    const destroy = () => {
        if (destroyed) {
            return;
        }
        destroyed = true;
        expired = true;
        clearTimeout(timer);
        clear();
        container.onkeydown = null;
        container.classList.remove('pin-pad');
        container.replaceChildren();
        window.removeEventListener('pagehide', destroy);
        window.removeEventListener('focus', checkExpiration);
    };
    window.addEventListener('pagehide', destroy, {once: true});
    window.addEventListener('focus', checkExpiration);
    render();
    checkExpiration();
    if (!expired) {
        grid.querySelector('button').focus();
    }
    return {clear, destroy, expire};
}

/** @brief PIN requirements consist only of ASCII digits and this slot's length range. */
function validatePINLength(pin, details) {
    return /^[0-9]+$/.test(pin) && pin.length >= details.pinMinLength && pin.length <= details.pinMaxLength;
}

/** @brief Collect and repeat a new PIN in memory before allowing a credential write. */
function mountConfirmedPINPad(container, options, submit) {
    let firstPIN = '';
    let pad = null;
    let destroyed = false;
    let expired = false;
    const deadline = Date.now() + (options.lifetimeMs || 60000);
    container.classList.add('pin-confirmation');
    const prompt = document.createElement('p');
    prompt.className = 'pin-confirmation__prompt';
    prompt.setAttribute('aria-live', 'polite');
    const entry = document.createElement('div');
    container.replaceChildren(prompt, entry);
    /** @brief Erase both entries and release handlers on close, cancel or completion. */
    function destroy() {
        if (destroyed) {
            return;
        }
        destroyed = true;
        firstPIN = '';
        if (pad) {
            pad.destroy();
            pad = null;
        }
        container.classList.remove('pin-confirmation');
        container.replaceChildren();
        window.removeEventListener('pagehide', destroy);
    }
    /** @brief Start a fresh keypad while keeping a single expiry for both entries. */
    function showEntry(repeat, mismatch = false) {
        if (destroyed || expired) {
            return;
        }
        if (pad) {
            pad.destroy();
        }
        prompt.hidden = !mismatch;
        prompt.textContent = repeat ? 'Repeat your new PIN' :
            (mismatch ? 'PINs do not match. Enter a new PIN.' : 'Enter a new PIN');
        pad = mountPINPad(entry, {...options, title: repeat ? 'Repeat your PIN' : 'Enter a new PIN',
            submitLabel: repeat ? (options.confirmLabel || 'Confirm PIN') : 'Continue', lifetimeMs: Math.max(1, deadline - Date.now()),
            onCancel: () => {
                destroy();
                if (options.onCancel) {
                    options.onCancel();
                }
            }, onExpire: () => {
                firstPIN = '';
                expired = true;
                prompt.hidden = false;
                prompt.textContent = 'PIN entry expired. Start again.';
                if (options.onExpire) {
                    options.onExpire();
                }
            }}, pin => {
                if (destroyed || expired) {
                    return;
                }
                if (Date.now() >= deadline) {
                    pad.expire();
                    return;
                }
                if (!repeat) {
                    firstPIN = pin;
                    showEntry(true);
                    return;
                }
                const matches = firstPIN === pin;
                firstPIN = '';
                if (!matches) {
                    showEntry(false, true);
                    return;
                }
                destroy();
                submit(pin);
            });
    }
    window.addEventListener('pagehide', destroy, {once: true});
    showEntry(false);
    return {destroy, clear: () => { firstPIN = ''; showEntry(false); }};
}

/** @brief Reuse the signed current-credential proof for a scoped credential-management operation. */
function requestCredentialChallenge(slotId, verification, operation, callbacks) {
    return $.ajax({
        url: '/api/v1/createChallengeToken',
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({slotId, verification, details: {operation}}),
        ...callbacks
    });
}
