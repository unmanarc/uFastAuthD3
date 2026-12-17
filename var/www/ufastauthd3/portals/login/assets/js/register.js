/** @file Public registration: verification, database-driven fields, credentials and delayed attempts. */
'use strict';

let registrationToken = '';
let registrationDeadline = 0;
let registrationExpiryTimer;
let registrationExpired = false;
const registrationFields = new Map();
const registrationCredentials = new Map();

/** @brief Stop the countdown when registration completes or must restart. */
function stopRegistrationCountdown() {
    clearInterval(registrationExpiryTimer);
    registrationDeadline = 0;
    document.getElementById('registrationTimeRemaining').hidden = true;
}

/** @brief Remove sensitive form state and return to login with a fixed expiration notice. */
function expireRegistration() {
    if (registrationExpired) {
        return;
    }
    registrationExpired = true;
    stopRegistrationCountdown();
    registrationToken = '';
    document.getElementById('registrationForm').reset();
    registrationFields.clear();
    registrationCredentials.clear();
    document.getElementById('registrationCredentials').replaceChildren();
    registrationMessage('Registration token expired. Please start registration again.');
    const destination = new URL('./', window.location.href);
    destination.search = window.location.search;
    if (!destination.searchParams.get('app')) {
        destination.searchParams.set('app', 'IAM_USRPORTAL');
    }
    destination.searchParams.set('registration', 'expired');
    window.location.replace(destination.href);
}

/** @brief Check elapsed time even after background-tab throttling or system sleep. */
function updateRegistrationCountdown() {
    if (!registrationDeadline) {
        return;
    }
    const seconds = Math.max(0, Math.ceil((registrationDeadline - Date.now()) / 1000));
    document.getElementById('registrationTimeRemaining').textContent =
        'Registration time remaining: ' + Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
    if (seconds === 0) {
        expireRegistration();
    }
}

/** @brief Give the user the full server-granted session lifetime and show its remaining time. */
function startRegistrationCountdown(seconds) {
    stopRegistrationCountdown();
    registrationExpired = false;
    registrationDeadline = Date.now() + seconds * 1000;
    document.getElementById('registrationTimeRemaining').hidden = false;
    registrationExpiryTimer = setInterval(updateRegistrationCountdown, 250);
    updateRegistrationCountdown();
}

/** @brief Present accessible status text, including image picker errors. */
function registrationMessage(message) {
    document.getElementById('registrationStatus').textContent = message;
}

/** @brief Adapt the shared image editor's error notification to this public page. */
function showTextToastError(message) {
    registrationMessage(message);
}

/** @brief Call a same-origin registration endpoint without persisting the short-lived JWT. */
async function registrationAPI(name, data, method = 'POST') {
    if (registrationExpired || (registrationDeadline && Date.now() >= registrationDeadline)) {
        expireRegistration();
        throw new Error('Registration token expired. Please start registration again.');
    }
    const response = await fetch('api/v1/' + name, {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
            'Content-Type': 'application/json',
            ...(registrationToken ? {Authorization: 'Bearer ' + registrationToken} : {})
        },
        ...(method === 'GET' ? {} : {body: JSON.stringify(data ?? {})})
    });
    const body = await response.json();
    if (!response.ok) {
        if (body.error === 'registration_token_expired') {
            expireRegistration();
        }
        const error = new Error(body.message || 'The request failed. Please try again.');
        error.body = body;
        error.status = response.status;
        throw error;
    }
    return body;
}

/** @brief Add a labeled control using DOM nodes so configured descriptions remain text. */
function registrationControl(container, labelText, type, required) {
    const wrapper = document.createElement('div');
    wrapper.className = 'mb-3 login-field';
    const label = document.createElement('label');
    label.className = 'form-label';
    const input = document.createElement(type === 'textarea' ? 'textarea' : 'input');
    input.id = 'registrationInput' + document.querySelectorAll('#registrationForm input, #registrationForm textarea').length;
    if (type !== 'textarea') {
        input.type = type;
    }
    input.className = type === 'checkbox' ? 'form-check-input ms-2' : 'form-control';
    input.required = required && type !== 'checkbox';
    label.htmlFor = input.id;
    label.textContent = labelText + (required ? ' *' : '');
    wrapper.append(label, input);
    container.append(wrapper);
    return input;
}

/** @brief Render grouped account fields and every mandatory credential in the default login schemes. */
function renderRegistration(schema) {
    registrationFields.clear();
    registrationCredentials.clear();
    const fields = document.getElementById('registrationFields');
    const credentials = document.getElementById('registrationCredentials');
    fields.replaceChildren();
    credentials.replaceChildren();
    const sorted = [...schema.fields].sort((a, b) =>
        a.groupOrderPriority - b.groupOrderPriority || a.orderPriority - b.orderPriority || a.name.localeCompare(b.name));
    let group = null;
    for (const field of sorted) {
        if (field.groupName && group !== field.groupName) {
            group = field.groupName;
            const heading = document.createElement('h2');
            heading.className = 'h6 mt-3';
            heading.textContent = group;
            fields.append(heading);
        }
        const types = {TEXTAREA: 'textarea', PASSWORD: 'password', EMAIL: 'email', NUMBER: 'number', DATE: 'date', CHECKBOX: 'checkbox', IMAGE: 'hidden'};
        const input = registrationControl(fields, field.description || field.name, types[field.fieldType] || 'text', !field.isOptionalField);
        if (field.isLoginIdentifier) {
            input.autocomplete = field.fieldType === 'EMAIL' ? 'email' : 'username';
            input.autocapitalize = 'none';
            input.spellcheck = false;
        }
        if (field.fieldType === 'IMAGE') {
            accountImages.mount(input, {...field, extendedAttribs: field.extendedAttributes}, () => {});
        }
        registrationFields.set(field.name, {field, input});
    }
    for (const slot of schema.slots) {
        const title = slot.details.description || 'Password';
        if (slot.details.passwordFunction === 5) {
            const secret = otplib.generateSecret();
            const canvas = document.createElement('canvas');
            canvas.setAttribute('aria-label', 'Scan with an authenticator app: ' + title);
            credentials.append(canvas);
            const uri = otplib.generateURI({secret, issuer: window.location.hostname, label: title});
            QRCode.toCanvas(canvas, uri, {width: 200}, error => {
                if (error) {
                    registrationMessage('Unable to draw the QR code. Use the setup key below.');
                }
            });
            const setup = document.createElement('p');
            setup.className = 'small text-break';
            setup.textContent = 'Authenticator setup key: ' + secret;
            credentials.append(setup);
            const code = registrationControl(credentials, title + ' verification code', 'text', true);
            code.pattern = '[0-9]{6}';
            code.maxLength = 6;
            code.inputMode = 'numeric';
            code.autocomplete = 'one-time-code';
            registrationCredentials.set(slot.slotId, {slot, secret, code});
        } else {
            const password = registrationControl(credentials, title, 'password', true);
            password.autocomplete = 'new-password';
            password.maxLength = slot.details.passwordFunction === 6 ? slot.details.pinMaxLength : 4096;
            const checklist = document.createElement('div');
            checklist.className = 'small mb-3';
            credentials.append(checklist);
            const confirm = registrationControl(credentials, 'Confirm ' + title, 'password', true);
            confirm.autocomplete = 'new-password';
            password.addEventListener('input', () => {
                if (slot.details.passwordFunction === 6) {
                    checklist.textContent = 'PIN length: ' + slot.details.pinMinLength + '–' + slot.details.pinMaxLength + ' digits';
                    return;
                }
                const result = validatePasswordAgainstStrength('', password.value, slot.details.strengthJSONValidator, registrationLogins());
                checklist.replaceChildren();
                for (const check of result.checks) {
                    const item = document.createElement('div');
                    item.className = check.passed ? 'text-success' : 'text-muted';
                    item.textContent = (check.passed ? '✓ ' : '○ ') + check.label;
                    checklist.append(item);
                }
            });
            registrationCredentials.set(slot.slotId, {slot, password, confirm});
        }
    }
    document.getElementById('registrationChallenge').hidden = true;
    document.getElementById('registrationForm').hidden = false;
    registrationMessage('Complete your details. Fields marked * are required.');
    fields.querySelector('input:not([type="hidden"]), textarea')?.focus();
}

/** @brief Collect login identifiers for password rules without exposing existing accounts. */
function registrationLogins() {
    return [...registrationFields.values()].filter(entry => entry.field.isLoginIdentifier).map(entry => entry.input.value).filter(Boolean);
}

/** @brief Run the expiring computational challenge in a disposable worker. */
async function startRegistration() {
    const button = document.getElementById('startRegistration');
    button.disabled = true;
    stopRegistrationCountdown();
    registrationToken = '';
    let worker;
    let timeout;
    try {
        registrationMessage('Verifying your browser…');
        const challenge = await registrationAPI('getRegistrationChallenge');
        const solution = await new Promise((resolve, reject) => {
            worker = new Worker('assets/js/registration-worker.js');
            timeout = setTimeout(() => { reject(new Error('Verification expired. Please try again.')); }, 110000);
            worker.onmessage = event => { resolve(event.data.solution); };
            worker.onerror = () => { reject(new Error('Browser verification failed. Please try again.')); };
            worker.postMessage(challenge);
        });
        const grant = await registrationAPI('solveRegistrationChallenge', {challengeId: challenge.challengeId, solution});
        registrationToken = grant.registrationToken;
        startRegistrationCountdown(grant.expiresIn);
        renderRegistration(await registrationAPI('getRegistrationData', null, 'GET'));
    } catch (error) {
        registrationMessage(error.message);
        if (error.body?.error === 'registration_disabled') {
            document.getElementById('registrationChallenge').hidden = true;
        }
    } finally {
        clearTimeout(timeout);
        worker?.terminate();
        button.disabled = false;
    }
}

/** @brief Show available alternatives as explicit, accessible choices without overwriting user input. */
function registrationSuggestions(suggestions) {
    const container = document.getElementById('registrationSuggestions');
    container.replaceChildren();
    for (const [name, suggestion] of Object.entries(suggestions ?? {})) {
        const entry = registrationFields.get(name);
        if (!entry) {
            continue;
        }
        const paragraph = document.createElement('p');
        paragraph.textContent = (entry.field.description || name) + ' is already in use. ';
        if (suggestion) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-outline-primary btn-sm';
            button.textContent = 'Use ' + suggestion;
            button.addEventListener('click', () => {
                entry.input.value = suggestion;
                paragraph.remove();
                entry.input.focus();
            });
            paragraph.append(button);
        } else {
            paragraph.append(document.createTextNode('Please choose another value.'));
        }
        container.append(paragraph);
    }
}

/** @brief Submit fixed data through the server-enforced delay, then display success or field conflicts. */
async function submitRegistration(event) {
    event.preventDefault();
    // Reject before building or sending a body containing a raw PIN.
    if (window.location.protocol !== 'https:' &&
        [...registrationCredentials.values()].some(entry => entry.slot.details.passwordFunction === 6)) {
        registrationMessage('PIN registration requires HTTPS.');
        return;
    }
    const fieldValues = {};
    const credentials = {};
    try {
        for (const [name, {field, input}] of registrationFields) {
            if (input.dataset.imageLoading === 'true') {
                throw new Error('Please wait for your image to finish loading.');
            }
            const value = field.fieldType === 'CHECKBOX' ? (input.checked ? 'true' : 'false') : input.value;
            if (!value && !field.isOptionalField) {
                throw new Error('Please complete: ' + (field.description || name));
            }
            if (value) {
                fieldValues[name] = value;
            }
        }
        for (const [slotId, entry] of registrationCredentials) {
            if (entry.password) {
                if (entry.password.value !== entry.confirm.value) {
                    throw new Error('Passwords do not match: ' + entry.slot.details.description);
                }
                if (entry.slot.details.passwordFunction === 6) {
                    if (!validatePINLength(entry.password.value, entry.slot.details)) {
                        registrationMessage('Enter a numeric PIN within the configured length range.');
                        return;
                    }
                    credentials[slotId] = {password: entry.password.value};
                    continue;
                }
                const result = validatePasswordAgainstStrength('', entry.password.value, entry.slot.details.strengthJSONValidator, registrationLogins());
                if (!result.valid) {
                    throw new Error('Password requirements: ' + result.checks.filter(check => !check.passed).map(check => check.label).join('; '));
                }
                credentials[slotId] = {password: entry.password.value};
            } else {
                credentials[slotId] = {secret: entry.secret, code: entry.code.value};
            }
        }
        document.getElementById('registrationInputs').disabled = true;
        document.getElementById('registrationSuggestions').replaceChildren();
        const payload = {fieldValues, credentials};
        let result = await registrationAPI('registerAccount', payload);
        while (result.pending) {
            // Reuse the identical body: changing a field restarts the server's delay.
            for (let seconds = result.retryAfterSeconds; seconds > 0; --seconds) {
                registrationMessage('Creating your account. Please wait ' + seconds + ' seconds…');
                await new Promise(resolve => { setTimeout(resolve, 1000); });
            }
            result = await registrationAPI('registerAccount', payload);
        }
        stopRegistrationCountdown();
        registrationMessage(result.message);
        registrationToken = '';
        document.getElementById('registrationForm').reset();
        document.getElementById('registrationForm').hidden = true;
        registrationCredentials.clear();
        document.getElementById('registrationCredentials').replaceChildren();
    } catch (error) {
        registrationMessage(error.message);
        registrationSuggestions(error.body?.suggestions);
        if (error.body?.error === 'invalid_session' || error.body?.error === 'registration_disabled' || error.body?.error === 'configuration_changed') {
            stopRegistrationCountdown();
            registrationToken = '';
            document.getElementById('registrationForm').hidden = true;
            document.getElementById('registrationChallenge').hidden = error.body.error === 'registration_disabled';
        }
    } finally {
        document.getElementById('registrationInputs').disabled = false;
    }
}

/** @brief Keep the original login destination and reveal registration only when enabled. */
async function initializeRegistration() {
    document.getElementById('registrationBack').href = './' + window.location.search;
    document.getElementById('startRegistration').addEventListener('click', startRegistration);
    document.getElementById('registrationForm').addEventListener('submit', submitRegistration);
    try {
        const app = new URLSearchParams(window.location.search).get('app') || 'IAM_USRPORTAL';
        const response = await fetch('api/v1/getApplicationLoginPublicData?' + encodeURIComponent(JSON.stringify({app})), {cache: 'no-store'});
        if (!response.ok) {
            throw new Error('Registration settings could not be loaded. Reload this page to try again.');
        }
        const data = await response.json();
        const enabled = data.registrationEnabled === true;
        document.getElementById('registrationChallenge').hidden = !enabled;
        registrationMessage(enabled ? 'Verify your browser to start registration.' : 'User registration is disabled.');
    } catch (error) {
        registrationMessage(error.message);
    }
}

document.addEventListener('visibilitychange', updateRegistrationCountdown);
window.addEventListener('focus', updateRegistrationCountdown);
initializeRegistration();
