'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto').webcrypto;
const source = fs.readFileSync(__dirname + '/../var/www/ufastauthd3/global/local/js/credentials.js', 'utf8');
const context = vm.createContext({crypto});
vm.runInContext(source, context);
for (let i = 0; i < 1000; ++i) {
    const digits = vm.runInContext('pinPermutation()', context);
    assert.equal([...digits].sort().join(''), '0123456789');
}
let draws = 0;
context.testCrypto = {getRandomValues: buffer => {
    buffer[0] = draws++ === 0 ? 0xffffffff : 7;
}};
assert.equal(vm.runInContext('pinRandomBelow(10, testCrypto)', context), 7);
assert.equal(draws, 2, 'Reject out-of-range draw rather than using biased modulo');
assert(!/localStorage|sessionStorage|document.cookie|console\./.test(source.slice(source.indexOf('function pinRandomBelow'))));
console.log('PIN keypad permutation tests passed');

// A small DOM fixture exercises masking and cleanup without a browser dependency.
class Element {
    constructor(tag = 'div') {
        this.tagName = tag;
        this.children = [];
        this.style = {};
        this.attributes = {};
        this.textContent = '';
        this.className = '';
        this.classList = {
            add: name => { this.className = (this.className + ' ' + name).trim(); },
            remove: name => { this.className = this.className.split(' ').filter(item => item !== name).join(' '); }
        };
    }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) { this.children = items; }
    setAttribute(key, value) { this.attributes[key] = value; }
    getAttribute(key) { return this.attributes[key]; }
    querySelectorAll(selector) {
        const action = selector.match(/^\[data-pin-action="([^"]+)"\]$/);
        const matches = item => selector.startsWith('.') ? item.className.split(' ').includes(selector.slice(1)) :
            (action ? item.attributes['data-pin-action'] === action[1] : item.tagName === selector);
        return this.children.flatMap(child => [...(matches(child) ? [child] : []), ...child.querySelectorAll(selector)]);
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0]; }
    focus() {}
}
let timeout;
let submitted;
context.document = {createElement: tag => new Element(tag)};
context.window = {addEventListener() {}, removeEventListener() {}};
context.setTimeout = fn => { timeout = fn; return 1; };
context.clearTimeout = () => {};
context.container = new Element();
context.submit = value => { submitted = value; };
let cancellations = 0;
context.cancel = () => { ++cancellations; };
vm.runInContext('var pad = mountPINPad(container, {pinMinLength:4,pinMaxLength:6,onCancel:cancel}, submit)', context);
const status = context.container.querySelector('.pin-pad__status');
const buttons = context.container.querySelectorAll('button');
const click = value => buttons.find(button => button.getAttribute('data-pin-action') === value).onclick();
click('0'); click('0'); click('7'); click('Backspace'); click('0'); click('7');
assert.equal(status.querySelectorAll('.pin-pad__dot--filled').length, 4);
click('Submit');
assert.equal(submitted, '0007');
assert.equal(status.querySelectorAll('.pin-pad__dot--filled').length, 0);
click('1'); click('Clear');
assert.equal(status.querySelectorAll('.pin-pad__dot--filled').length, 0);
click('1');
timeout();
assert.match(context.container.children[0].textContent, /expired/);
context.container.querySelector('[data-pin-action="Cancel"]').onclick();
assert.equal(cancellations, 1, 'Expired PIN entry can still be cancelled');
assert.equal(context.container.children.length, 0);

context.pinBounds = {pinMinLength: 6, pinMaxLength: 8};
for (const pin of ['000007', '0000007', '00000007']) {
    context.pinCandidate = pin;
    assert.equal(vm.runInContext('validatePINLength(pinCandidate, pinBounds)', context), true);
}
for (const pin of ['00007', '000000007', 'Abcd12', '12345!']) {
    context.pinCandidate = pin;
    assert.equal(vm.runInContext('validatePINLength(pinCandidate, pinBounds)', context), false);
}

vm.runInContext('pad = mountPINPad(container, {pinMinLength:6,pinMaxLength:8}, submit)', context);
const rangedButtons = context.container.querySelectorAll('button');
const zero = rangedButtons.find(button => button.textContent === '0');
const submitPIN = rangedButtons.find(button => button.getAttribute('data-pin-action') === 'Submit');
submitted = undefined;
for (let i = 0; i < 5; ++i) {
    zero.onclick();
}
submitPIN.onclick();
assert.equal(submitted, undefined, 'Do not submit below this slot minimum');
for (let i = 0; i < 5; ++i) {
    zero.onclick();
}
assert.equal(context.container.querySelectorAll('.pin-pad__dot--filled').length, 8, 'Stop entry at this slot maximum');
submitPIN.onclick();
assert.equal(submitted, '00000000', 'Allow repeated digits without password strength rules');
vm.runInContext('pad.destroy()', context);

/** @brief Enter one PIN and submit the currently visible keypad. */
function enterPadPIN(host, pin, confirmed = false) {
    const entry = confirmed ? host.children[1] : host;
    const buttons = entry.querySelectorAll('button');
    for (const digit of pin) {
        buttons.find(button => button.textContent === digit).onclick();
    }
    buttons.find(button => button.getAttribute('data-pin-action') === 'Submit').onclick();
}
submitted = undefined;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
enterPadPIN(context.container, '0007', true);
assert.equal(submitted, undefined, 'First entry cannot submit a credential');
assert.match(context.container.children[0].textContent, /Repeat/);
enterPadPIN(context.container, '0008', true);
assert.equal(submitted, undefined, 'Mismatched entries cannot submit a credential');
assert.match(context.container.children[0].textContent, /do not match/);
enterPadPIN(context.container, '0029', true);
enterPadPIN(context.container, '0029', true);
assert.equal(submitted, '0029', 'Only matching entries submit, preserving leading zeros');
assert.equal(context.container.children.length, 0, 'Submission removes both entries');

submitted = undefined;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
enterPadPIN(context.container, '0007', true);
const staleButtons = context.container.querySelectorAll('button');
timeout();
assert.match(context.container.children[0].textContent, /expired/);
staleButtons.find(button => button.getAttribute('data-pin-action') === 'Submit').onclick();
assert.equal(submitted, undefined, 'Expired confirmation cannot submit');
context.container.querySelector('[data-pin-action="Cancel"]').onclick();
assert.equal(context.container.children.length, 0, 'Expired confirmation can still be cancelled');
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
enterPadPIN(context.container, '0007', true);
context.container.querySelector('[data-pin-action="Cancel"]').onclick();
assert.equal(context.container.children.length, 0, 'Cancellation removes both PIN entries');
assert.equal(submitted, undefined);

/** @brief Run actual modal handlers against a minimal DOM and record secure API requests. */
function modalFixture() {
    const states = new Map();
    const requests = [];
    const state = id => {
        if (!states.has(id)) {
            states.set(id, {value: '', classes: new Set(), events: new Map(), node: new Element()});
        }
        return states.get(id);
    };
    const jq = selector => {
        const items = selector.split(',').map(id => state(id.trim()));
        const api = {
            val(value) { if (value === undefined) { return items[0].value; } items.forEach(item => { item.value = value; }); return api; },
            text(value) { items.forEach(item => { item.node.textContent = value; }); return api; },
            attr(name, value) { items.forEach(item => item.node.setAttribute(name, value)); return api; },
            removeAttr(name) { items.forEach(item => { delete item.node.attributes[name]; }); return api; },
            html() { return api; }, focus() { return api; }, prop() { return api; },
            empty() { items.forEach(item => item.node.replaceChildren()); return api; },
            remove() { items.forEach(item => item.node.replaceChildren()); return api; },
            addClass(value) { items.forEach(item => item.classes.add(value)); return api; },
            removeClass(value) { items.forEach(item => item.classes.delete(value)); return api; },
            toggleClass(value, hidden) { items.forEach(item => hidden ? item.classes.add(value) : item.classes.delete(value)); return api; },
            hasClass(value) { return items[0].classes.has(value); },
            on(name, handler) { items.forEach(item => item.events.set(name, {handler, once: false})); return api; },
            one(name, handler) { items.forEach(item => item.events.set(name, {handler, once: true})); return api; },
            off(name) { items.forEach(item => item.events.delete(name)); return api; },
            modal(action) {
                items.forEach(item => {
                    if (action === 'show') { item.classes.add('show'); }
                    for (const [name, event] of [...item.events]) {
                        if (name.startsWith(action === 'show' ? 'shown.bs.modal' : 'hide.bs.modal')) {
                            if (event.once) { item.events.delete(name); }
                            event.handler();
                        }
                    }
                    if (action === 'hide') { item.classes.delete('show'); }
                });
                return api;
            }
        };
        return api;
    };
    jq.ajax = request => { requests.push(request); };
    jq.each = (items, callback) => {
        for (const [index, item] of items.entries()) {
            if (callback(index, item) === false) {
                break;
            }
        }
    };
    const sandbox = vm.createContext({crypto, location: {protocol: 'https:'}});
    sandbox.$ = jq;
    sandbox.window = {location: sandbox.location, addEventListener() {}, removeEventListener() {}};
    sandbox.document = {createElement: tag => new Element(tag), getElementById: id => state('#' + id).node};
    sandbox.setTimeout = () => 1;
    sandbox.clearTimeout = () => {};
    sandbox.resetModalAlerts = () => {};
    sandbox.showTextToastSuccess = () => {};
    sandbox.loadCredentials = () => {};
    sandbox.ufad3_accountPublicData = {body: {displayName: 'Test account', logins: []}};
    sandbox.credentialsList = [{slotId: 61, isActive: true, credential: {slotDetails: {
        description: 'PIN', passwordFunction: 6, pinMinLength: 4, pinMaxLength: 6, scrambledKeypad: true
    }}}];
    vm.runInContext(source, sandbox);
    for (const name of ['activatepwd', 'changepwd', 'changeotp', 'deletecredential', 'emergencylock']) {
        const markup = fs.readFileSync(__dirname + '/../var/www/ufastauthd3/portals/user/includes/modals/credentials/inc.modal.' + name + '.html', 'utf8');
        vm.runInContext(markup.match(/<script>([\s\S]*?)<\/script>/)[1], sandbox);
    }
    return {sandbox, state, requests, jq};
}
const activation = modalFixture();
vm.runInContext('openActivatePasswordModal(0)', activation.sandbox);
assert(activation.state('#activatePasswordFields').classes.has('d-none'));
enterPadPIN(activation.state('#activatePINEntry').node, '0007', true);
assert.equal(activation.requests.length, 0);
enterPadPIN(activation.state('#activatePINEntry').node, '0008', true);
assert.equal(activation.requests.length, 0);
enterPadPIN(activation.state('#activatePINEntry').node, '0029', true);
enterPadPIN(activation.state('#activatePINEntry').node, '0029', true);
assert.equal(activation.requests.length, 1);
assert.equal(activation.requests[0].url, '/api/v1/activateCredential');
assert.equal(JSON.parse(activation.requests[0].data).hash, '0029');
assert.equal(activation.state('#activateNewPassword').value, '');
activation.requests[0].error({});
assert.match(activation.state('#activatePINEntry').node.children[0].textContent, /Enter a new PIN/);
activation.jq('#modalActivatePassword').modal('hide');
assert.equal(activation.state('#activatePINEntry').node.children.length, 0);

const change = modalFixture();
vm.runInContext('openChangePasswordModal(0)', change.sandbox);
assert(change.state('#changeCurrentPasswordFields').classes.has('d-none'));
enterPadPIN(change.state('#changeCurrentPINEntry').node, '0007');
assert.equal(change.requests[0].url, '/api/v1/createChallengeToken');
assert.equal(JSON.parse(change.requests[0].data).verification, '0007');
assert.equal(change.requests.length, 1, 'Changing a PIN first authenticates the current credential');
change.requests[0].success({});
assert.equal(change.state('#changeCurrentPasswordStored').value, '', 'Current PIN never enters a hidden input');
enterPadPIN(change.state('#changePINEntry').node, '0029', true);
assert.equal(change.requests.length, 1, 'No credential change before confirmation');
enterPadPIN(change.state('#changePINEntry').node, '0029', true);
assert.equal(change.requests.length, 2);
assert.equal(change.requests[1].url, '/api/v1/changeCredential');
assert.equal(JSON.parse(change.requests[1].data).credential.hash, '0029');
change.requests[1].error({});
assert.match(change.state('#changePINEntry').node.children[0].textContent, /Enter a new PIN/);
change.jq('#modalChangePassword').modal('hide');
assert.equal(change.state('#changePINEntry').node.children.length, 0);

const cancelled = modalFixture();
vm.runInContext('openChangePasswordModal(0)', cancelled.sandbox);
enterPadPIN(cancelled.state('#changeCurrentPINEntry').node, '0007');
cancelled.jq('#modalChangePassword').modal('hide');
cancelled.requests[0].success({});
assert.equal(cancelled.state('#changePINEntry').node.children.length, 0, 'Late verification cannot reopen a cancelled PIN change');
console.log('PIN activation and change confirmation tests passed');

const rejected = modalFixture();
vm.runInContext('openChangePasswordModal(0)', rejected.sandbox);
enterPadPIN(rejected.state('#changeCurrentPINEntry').node, '0007');
rejected.requests[0].error({});
assert(rejected.state('#changeCurrentPINEntry').node.children.length > 0, 'A failed current-PIN check renders a fresh keypad');
assert.equal(rejected.state('#changePINEntry').node.children.length, 0, 'An incorrect current PIN cannot start replacement');
rejected.jq('#modalChangePassword').modal('hide');

const insecure = modalFixture();
insecure.sandbox.location.protocol = 'http:';
vm.runInContext('openActivatePasswordModal(0)', insecure.sandbox);
vm.runInContext('openChangePasswordModal(0)', insecure.sandbox);
assert.equal(insecure.requests.length, 0, 'PIN entry over HTTP cannot send credentials');
assert.equal(insecure.state('#activatePINEntry').node.children.length, 0);
assert.equal(insecure.state('#changeCurrentPINEntry').node.children.length, 0);

const passwords = modalFixture();
passwords.sandbox.credentialsList.push({slotId: 1, credential: {slotDetails: {description: 'Password', passwordFunction: 1}}});
vm.runInContext('openActivatePasswordModal(1)', passwords.sandbox);
vm.runInContext('openChangePasswordModal(1)', passwords.sandbox);
assert(!passwords.state('#activatePasswordFields').classes.has('d-none'), 'Password activation retains password fields');
assert(!passwords.state('#changeCurrentPasswordFields').classes.has('d-none'), 'Password changes retain current-password verification');
assert(!passwords.state('#changePasswordFields').classes.has('d-none'), 'Password changes retain the password confirmation form');

const pagehideListeners = new Set();
context.window = {
    addEventListener: (name, callback) => { if (name === 'pagehide') { pagehideListeners.add(callback); } },
    removeEventListener: (name, callback) => { if (name === 'pagehide') { pagehideListeners.delete(callback); } }
};
submitted = undefined;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
enterPadPIN(context.container, '0007', true);
for (const listener of [...pagehideListeners]) {
    listener();
}
assert.equal(context.container.children.length, 0, 'Page exit removes pending PIN confirmation');
assert.equal(pagehideListeners.size, 0, 'Page exit releases confirmation and keypad handlers');
assert.equal(submitted, undefined);

const deletion = modalFixture();
vm.runInContext('openDeleteCredentialModal(0)', deletion.sandbox);
assert(deletion.state('#deleteVerificationSection').classes.has('d-none'), 'PIN deletion uses the keypad instead of a text field');
assert.equal(deletion.state('#deletePINEntry').node.querySelector('.pin-pad__submit').textContent, 'Deactivate');
assert.equal(deletion.requests.length, 0);
enterPadPIN(deletion.state('#deletePINEntry').node, '0007');
assert.equal(deletion.requests.length, 1);
assert.equal(deletion.requests[0].url, '/api/v1/removeCredential');
assert.equal(deletion.requests[0].type, 'DELETE');
assert.equal(JSON.parse(deletion.requests[0].data).verification, '0007', 'PIN deletion preserves leading zeros');
assert.equal(deletion.state('#deleteVerificationValue').value, '', 'Deletion PIN stays out of the legacy input');
deletion.requests[0].error({});
assert(deletion.state('#deletePINEntry').node.querySelector('.pin-pad__grid'), 'Failed verification offers a fresh PIN pad');
deletion.jq('#modalDeleteCredential').modal('hide');
assert.equal(deletion.state('#deletePINEntry').node.children.length, 0, 'Closing deletion clears the PIN pad');
deletion.requests[0].error({});
assert.equal(deletion.state('#deletePINEntry').node.children.length, 0, 'Late errors cannot reopen cancelled deletion');
vm.runInContext('openDeleteCredentialModal(0)', deletion.sandbox);
enterPadPIN(deletion.state('#deletePINEntry').node, '0007');
deletion.requests[1].success({});
assert(!deletion.state('#modalDeleteCredential').classes.has('show'), 'Successful verified deletion closes the modal');

vm.runInContext('openDeleteCredentialModal(0)', insecure.sandbox);
assert.equal(insecure.requests.length, 0, 'PIN deletion cannot send credentials over HTTP');
assert.equal(insecure.state('#deletePINEntry').node.children.length, 0);

passwords.sandbox.credentialsList.push({slotId: 5, credential: {slotDetails: {description: 'OTP', passwordFunction: 5}}});
vm.runInContext('openDeleteCredentialModal(1)', passwords.sandbox);
assert(!passwords.state('#deleteVerificationSection').classes.has('d-none'));
assert.equal(passwords.state('#deleteVerificationValue').node.getAttribute('type'), 'password');
vm.runInContext('openDeleteCredentialModal(2)', passwords.sandbox);
assert(!passwords.state('#deleteVerificationSection').classes.has('d-none'));
assert.equal(passwords.state('#deleteVerificationValue').node.getAttribute('type'), 'text');
assert.equal(passwords.state('#deleteVerificationValue').node.getAttribute('pattern'), '[0-9]{6}');
console.log('PIN deletion verification tests passed');

/** @brief Exercise actual login screens and session restart with shared PIN controls. */
function loginFixture(canSkip) {
    const fixture = modalFixture();
    const {sandbox, state} = fixture;
    fixture.redirects = 0;
    fixture.reloads = 0;
    sandbox.location.reload = () => { ++fixture.reloads; };
    sandbox.document.querySelector = selector => state(selector).node;
    state('#genericPasswordForm').node.after = node => { state('#pinChallenge').node = node; };
    sandbox.updateTextMessage = () => {};
    sandbox.showErrorWithXHR = () => {};
    sandbox.sessionKeepAuthenticated = false;
    sandbox.atob = atob;
    sandbox.setTimeout = callback => { fixture.expire = callback; return 1; };
    for (const script of ['login-auth', 'login-change-password', 'login-session']) {
        vm.runInContext(fs.readFileSync(__dirname + '/../var/www/ufastauthd3/portals/login/assets/js/' + script + '.js', 'utf8'), sandbox);
    }
    sandbox.loadTokenAndRedirect = () => { ++fixture.redirects; };
    sandbox.window.canSkipPasswordChange = canSkip;
    vm.runInContext('currentSlot = {slotId:61,details:{passwordFunction:6,pinMinLength:4,pinMaxLength:6}};' +
        'cachedLastAuthorizeResponse = {mustChangeCredential:false,nextSlot:null}', sandbox);
    return fixture;
}

const skippable = loginFixture(true);
vm.runInContext('showChangePasswordScreen()', skippable.sandbox);
const skippableHost = skippable.state('#pinChallenge').node;
enterPadPIN(skippableHost, '0007', true);
skippableHost.querySelectorAll('button').find(button => button.textContent === 'Skip PIN change').onclick();
assert.equal(skippable.redirects, 1, 'Skippable PIN expiration continues the signed login');
assert.equal(skippable.requests.length, 0, 'Skipping does not replace the credential');
assert.equal(skippableHost.children.length, 0, 'Skipping discards any pending replacement PIN');

const mandatory = loginFixture(false);
vm.runInContext('showChangePasswordScreen()', mandatory.sandbox);
assert(!mandatory.state('#pinChallenge').node.querySelectorAll('button').some(button => button.textContent === 'Skip PIN change'),
    'Mandatory PIN replacement cannot be skipped');
enterPadPIN(mandatory.state('#pinChallenge').node, '0007', true);
mandatory.expire();
mandatory.state('#pinChallenge').node.querySelector('[data-pin-action="Cancel"]').onclick();
assert.equal(mandatory.requests.length, 1);
assert.equal(mandatory.requests[0].url, 'api/v1/logout', 'Expired confirmation can restart authentication');
assert.equal(mandatory.state('#pinChallenge').node.children.length, 0);

const expiredLogin = loginFixture(false);
expiredLogin.sandbox.expiredToken = 'header.' + Buffer.from(JSON.stringify({exp: 1})).toString('base64url') + '.signature';
vm.runInContext('transientToken = expiredToken; showNextSlot()', expiredLogin.sandbox);
const expiredHost = expiredLogin.state('#pinChallenge').node;
const expiredSubmit = expiredHost.querySelector('[data-pin-action="Submit"]');
expiredLogin.expire();
if (expiredSubmit) {
    expiredSubmit.onclick();
}
assert.equal(expiredLogin.requests.length, 0, 'Expired login cannot submit a PIN');
const restart = expiredHost.querySelector('[data-pin-action="Cancel"]');
assert.equal(restart.textContent, 'Start again');
restart.onclick();
assert.equal(expiredLogin.requests[0].url, 'api/v1/logout', 'Restart discards expired signed authentication state');
expiredLogin.requests[0].success({});
assert.equal(expiredLogin.reloads, 1, 'Restart returns to a fresh login');
console.log('PIN expiration and optional replacement tests passed');

/** @brief Run registration against recorded fetch calls without a browser or network. */
function registrationFixture(protocol, passwordFunction = 6) {
    const nodes = new Map();
    const requests = [];
    const node = id => {
        if (!nodes.has(id)) {
            nodes.set(id, {hidden: false, disabled: false, textContent: '', addEventListener() {}, replaceChildren() {}, reset() {}});
        }
        return nodes.get(id);
    };
    const sandbox = vm.createContext({
        window: {location: {protocol, search: ''}, addEventListener() {}},
        document: {getElementById: node, addEventListener() {}},
        URLSearchParams, clearInterval,
        fetch: async (url, request) => {
            requests.push({url, request});
            return {ok: true, json: async () => ({registrationEnabled: true, message: 'Account created'})};
        }
    });
    vm.runInContext(source, sandbox);
    vm.runInContext(fs.readFileSync(__dirname + '/../var/www/ufastauthd3/portals/login/assets/js/register.js', 'utf8'), sandbox);
    sandbox.passwordFunction = passwordFunction;
    vm.runInContext("registrationCredentials.set(61, {slot:{details:{passwordFunction,pinMinLength:4,pinMaxLength:6}}," +
        "password:{value:'0007'},confirm:{value:'0007'}})", sandbox);
    return {sandbox, node, requests};
}

/** @brief Check both refusal before transmission and successful PIN registration over HTTPS. */
async function testRegistrationTransport() {
    const registration = registrationFixture('http:');
    await vm.runInContext('submitRegistration({preventDefault() {}})', registration.sandbox);
    assert(!registration.requests.some(request => request.url === 'api/v1/registerAccount'), 'HTTP registration never transmits the PIN');
    assert.match(registration.node('registrationStatus').textContent, /HTTPS/);
    registration.sandbox.window.location.protocol = 'https:';
    await vm.runInContext('submitRegistration({preventDefault() {}})', registration.sandbox);
    const submission = registration.requests.find(request => request.url === 'api/v1/registerAccount');
    assert.equal(JSON.parse(submission.request.body).credentials['61'].password, '0007', 'HTTPS registration preserves leading zeros');

    const password = registrationFixture('http:', 1);
    await vm.runInContext('submitRegistration({preventDefault() {}})', password.sandbox);
    assert(password.requests.some(request => request.url === 'api/v1/registerAccount'), 'The PIN transport check preserves existing password behavior');
    console.log('PIN registration transport tests passed');
}
testRegistrationTransport().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

const emergency = modalFixture();
vm.runInContext('openEmergencyLockModal(0)', emergency.sandbox);
assert(emergency.state('#emergencyCurrentFields').classes.has('d-none'));
enterPadPIN(emergency.state('#emergencyCurrentPIN').node, '0007');
assert.equal(JSON.parse(emergency.requests[0].data).details.operation, 'setDuressCredential');
assert.equal(JSON.parse(emergency.requests[0].data).verification, '0007');
assert.equal(emergency.requests.length, 1, 'Emergency setup starts with the normal credential');
emergency.requests[0].success({});
enterPadPIN(emergency.state('#emergencyNewPIN').node, '0082', true);
assert.equal(emergency.requests.length, 1, 'Emergency PINs require confirmation');
enterPadPIN(emergency.state('#emergencyNewPIN').node, '0082', true);
assert.equal(emergency.requests[1].url, '/api/v1/setDuressCredential');
assert.equal(emergency.requests[1].type, 'PUT');
assert.deepEqual(JSON.parse(emergency.requests[1].data), {slotId: 61, secret: '0082'});
emergency.requests[1].error({status: 401});
assert(!emergency.state('#emergencyLockVerify').classes.has('d-none'), 'Expired proof requires current PIN verification again');
emergency.jq('#modalEmergencyLock').modal('hide');
emergency.requests[1].error({status: 400});
assert.equal(emergency.state('#emergencyCurrentPIN').node.children.length, 0, 'Late API errors cannot reopen closed emergency setup');
assert.equal(vm.runInContext('emergencyLockState', emergency.sandbox), null);

const emergencyDenied = modalFixture();
vm.runInContext('openEmergencyLockModal(0)', emergencyDenied.sandbox);
enterPadPIN(emergencyDenied.state('#emergencyCurrentPIN').node, '9999');
emergencyDenied.requests[0].error({});
assert(emergencyDenied.state('#emergencyCurrentPIN').node.children.length > 0, 'Failed verification offers fresh PIN entry');
assert.equal(emergencyDenied.state('#emergencyNewPIN').node.children.length, 0, 'Incorrect current PIN cannot configure emergency protection');
emergencyDenied.jq('#modalEmergencyLock').modal('hide');

const emergencyRemove = modalFixture();
vm.runInContext('openEmergencyLockModal(0, true)', emergencyRemove.sandbox);
enterPadPIN(emergencyRemove.state('#emergencyCurrentPIN').node, '0007');
assert.equal(JSON.parse(emergencyRemove.requests[0].data).details.operation, 'removeDuressCredential');
emergencyRemove.requests[0].success({});
assert.equal(emergencyRemove.requests[1].url, '/api/v1/removeDuressCredential');
assert.equal(emergencyRemove.requests[1].type, 'DELETE');
assert.deepEqual(JSON.parse(emergencyRemove.requests[1].data), {slotId: 61}, 'Removal declares the intended slot even if another response overwrites its cookie');
emergencyRemove.requests[1].success({});
assert(!emergencyRemove.state('#modalEmergencyLock').classes.has('show'), 'Verified removal closes the dialog');

const emergencyPassword = modalFixture();
emergencyPassword.sandbox.credentialsList[0].credential.slotDetails.passwordFunction = 1;
vm.runInContext('openEmergencyLockModal(0)', emergencyPassword.sandbox);
emergencyPassword.state('#emergencyCurrentSecret').value = 'normal-password';
vm.runInContext('verifyEmergencyLockCredential()', emergencyPassword.sandbox);
assert.equal(emergencyPassword.state('#emergencyCurrentSecret').value, '', 'Verification clears the normal password input');
emergencyPassword.requests[0].success({});
emergencyPassword.state('#emergencyNewPassword').value = 'emergency-password';
emergencyPassword.state('#emergencyConfirmPassword').value = 'different';
vm.runInContext('submitEmergencyLock()', emergencyPassword.sandbox);
assert.equal(emergencyPassword.requests.length, 1, 'Mismatched emergency passwords cannot be sent');
emergencyPassword.state('#emergencyConfirmPassword').value = 'emergency-password';
vm.runInContext('submitEmergencyLock()', emergencyPassword.sandbox);
assert.equal(JSON.parse(emergencyPassword.requests[1].data).secret, 'emergency-password');
assert.equal(emergencyPassword.state('#emergencyNewPassword').value, '', 'Submission clears the emergency password input');
emergencyPassword.jq('#modalEmergencyLock').modal('hide');

const emergencyOTP = modalFixture();
emergencyOTP.sandbox.credentialsList[0].credential.slotDetails.passwordFunction = 5;
emergencyOTP.sandbox.otplib = {
    generateSecret: () => 'GEZDGNBVGY3TQOJQ',
    generateURI: options => { assert.equal(options.label, 'Emergency Lock - PIN'); return 'otpauth:test'; }
};
emergencyOTP.sandbox.QRCode = {toCanvas: (canvas, uri, options, callback) => { callback(null); }};
vm.runInContext('openEmergencyLockModal(0)', emergencyOTP.sandbox);
assert.equal(emergencyOTP.state('#emergencyCurrentSecret').node.getAttribute('pattern'), '[0-9]{6}');
emergencyOTP.state('#emergencyCurrentSecret').value = '123456';
vm.runInContext('verifyEmergencyLockCredential()', emergencyOTP.sandbox);
emergencyOTP.requests[0].success({});
assert(!emergencyOTP.state('#emergencyOTPSetup').classes.has('d-none'), 'TOTP slots provision a second authenticator');
emergencyOTP.state('#emergencyOTPCode').value = '654321';
vm.runInContext('submitEmergencyLock()', emergencyOTP.sandbox);
assert.deepEqual(JSON.parse(emergencyOTP.requests[1].data), {slotId: 61, secret: 'GEZDGNBVGY3TQOJQ', code: '654321'});
emergencyOTP.jq('#modalEmergencyLock').modal('hide');
assert.equal(vm.runInContext('emergencyLockState', emergencyOTP.sandbox), null, 'Closing TOTP setup drops the new seed');

const emergencyHTTP = modalFixture();
emergencyHTTP.sandbox.location.protocol = 'http:';
vm.runInContext('openEmergencyLockModal(0); verifyEmergencyLockCredential("0007"); submitEmergencyLock("0082")', emergencyHTTP.sandbox);
assert.equal(emergencyHTTP.requests.length, 0, 'Emergency configuration never transmits secrets over HTTP');
assert.equal(emergencyHTTP.state('#emergencyCurrentPIN').node.children.length, 0);
assert.match(emergencyHTTP.state('#emergencyLockError').node.textContent, /HTTPS/);
const inactiveEmergency = modalFixture();
inactiveEmergency.sandbox.credentialsList[0].isActive = false;
vm.runInContext('openEmergencyLockModal(0)', inactiveEmergency.sandbox);
assert(!inactiveEmergency.state('#modalEmergencyLock').classes.has('show'), 'Empty slots cannot open emergency setup');
console.log('Emergency Lock configuration tests passed');

// Render the actual credential cards to check menu availability and existing deactivation rules.
const menus = modalFixture();
menus.sandbox.formatTimestamp = () => '-';
const menuMarkup = [];
const menuJQ = selector => {
    if (selector === menus.sandbox.document) {
        return {ready() {}};
    }
    const api = menus.jq(selector);
    api.append = value => { menuMarkup.push(value); return api; };
    return api;
};
menuJQ.each = (items, callback) => items.forEach((item, index) => callback(index, item));
menus.sandbox.$ = menuJQ;
const credentialPage = fs.readFileSync(__dirname + '/../var/www/ufastauthd3/portals/user/credentials.html', 'utf8');
const pageScripts = [...credentialPage.matchAll(/<script>([\s\S]*?)<\/script>/g)];
vm.runInContext(pageScripts[pageScripts.length - 1][1], menus.sandbox);
vm.runInContext('renderCredentials(credentialsList)', menus.sandbox);
assert.match(menuMarkup[0], /Credential options/);
assert.match(menuMarkup[0], /Configure Emergency Lock/);
assert.match(menuMarkup[0], /Deactivate credential/);
menuMarkup.length = 0;
menus.sandbox.credentialsList[0].hasDuressCredential = true;
menus.sandbox.credentialsList[0].slotId = 1;
vm.runInContext('renderCredentials(credentialsList)', menus.sandbox);
assert.match(menuMarkup[0], /Replace Emergency Lock/);
assert.match(menuMarkup[0], /Remove Emergency Lock/);
assert(!menuMarkup[0].includes('Deactivate credential'), 'Master credential keeps its existing deactivation restriction');
menuMarkup.length = 0;
menus.sandbox.credentialsList[0].isActive = false;
vm.runInContext('renderCredentials(credentialsList)', menus.sandbox);
assert(!menuMarkup[0].includes('Emergency Lock'), 'Inactive slots do not expose emergency configuration');
console.log('Credential emergency menus tests passed');

// A rejected normal replacement proof must return to current-credential verification.
const stalePasswordProof = modalFixture();
vm.runInContext('openChangePasswordModal(0)', stalePasswordProof.sandbox);
enterPadPIN(stalePasswordProof.state('#changeCurrentPINEntry').node, '0007');
stalePasswordProof.requests[0].success({});
enterPadPIN(stalePasswordProof.state('#changePINEntry').node, '0082', true);
enterPadPIN(stalePasswordProof.state('#changePINEntry').node, '0082', true);
assert.equal(JSON.parse(stalePasswordProof.requests[1].data).slotId, 61, 'Normal PIN replacement declares its intended slot');
stalePasswordProof.requests[1].error({status: 401});
assert(!stalePasswordProof.state('#changePasswordStep1').classes.has('d-none'));
assert(stalePasswordProof.state('#changePasswordStep2').classes.has('d-none'));
assert(stalePasswordProof.state('#changeCurrentPINEntry').node.children.length > 0, 'Stale normal PIN proof starts fresh verification');
assert.equal(stalePasswordProof.state('#changeCurrentPasswordStored').value, '');
stalePasswordProof.jq('#modalChangePassword').modal('hide');

const latePasswordProof = modalFixture();
latePasswordProof.sandbox.credentialsList[0].credential.slotDetails.passwordFunction = 1;
vm.runInContext('openChangePasswordModal(0)', latePasswordProof.sandbox);
latePasswordProof.state('#changeCurrentPassword').value = 'secret';
vm.runInContext('verifyCurrentPassword()', latePasswordProof.sandbox);
latePasswordProof.jq('#modalChangePassword').modal('hide');
latePasswordProof.requests[0].success({});
assert(latePasswordProof.state('#changePasswordStep2').classes.has('d-none'), 'Late password verification cannot reopen a cancelled flow');

const normalOTP = modalFixture();
normalOTP.sandbox.credentialsList[0].credential.slotDetails.passwordFunction = 5;
normalOTP.sandbox.otplib = {
    generateSecret: () => 'GEZDGNBVGY3TQOJQ',
    generateURI: () => 'otpauth:test',
    verifySync: () => ({valid: true})
};
normalOTP.sandbox.QRCode = {toCanvas: (canvas, uri, options, callback) => { callback(null); }};
vm.runInContext('openChangeOTPModal(0)', normalOTP.sandbox);
normalOTP.state('#changeOtpCurrentVerification').value = '123456';
vm.runInContext('submitChangeOtpStep1(); submitChangeOtpStep1()', normalOTP.sandbox);
assert.equal(normalOTP.requests.length, 1, 'Do not send the same current OTP twice while verification is pending');
normalOTP.requests[0].success({});
normalOTP.requests[0].complete();
normalOTP.state('#changeOtpVerificationCode').value = '654321';
vm.runInContext('submitChangeOtpStep2(); submitChangeOtpStep2()', normalOTP.sandbox);
assert.equal(normalOTP.requests.length, 2, 'Do not duplicate normal authenticator replacement');
assert.equal(JSON.parse(normalOTP.requests[1].data).slotId, 61, 'Normal OTP replacement declares its intended slot');
normalOTP.requests[1].error({status: 401});
normalOTP.requests[1].complete();
assert(!normalOTP.state('#changeOtpStep1').classes.has('d-none'), 'A stale OTP proof returns to current-credential verification');
assert(normalOTP.state('#changeOtpStep2').classes.has('d-none'));
assert.equal(vm.runInContext('changeOtpGeneratedSecret', normalOTP.sandbox), '', 'Reverification discards the pending authenticator seed');
normalOTP.state('#changeOtpCurrentVerification').value = '123456';
vm.runInContext('submitChangeOtpStep1()', normalOTP.sandbox);
normalOTP.jq('#modalChangeOTP').modal('hide');
normalOTP.requests[2].success({});
normalOTP.requests[2].complete();
assert(normalOTP.state('#changeOtpStep2').classes.has('d-none'), 'Late OTP verification cannot reopen a cancelled flow');
assert.equal(vm.runInContext('changeOtpGeneratedSecret', normalOTP.sandbox), '');
console.log('Normal credential proof lifecycle tests passed');

/** @brief Enter digits without relying on a browser's asynchronous event loop. */
function typePIN(host, value) {
    for (const digit of value) {
        host.querySelectorAll('button').find(button => button.textContent === digit).onclick();
    }
}

// Advance wall-clock time without running timers, as when a background tab resumes.
const nativePINDate = vm.runInContext('Date', context);
let pinNow = 1000;
class PINTestDate extends nativePINDate {
    static now() { return pinNow; }
}
context.Date = PINTestDate;
submitted = undefined;
vm.runInContext('pad = mountPINPad(container, {pinMinLength:4,pinMaxLength:6,lifetimeMs:1000}, submit)', context);
typePIN(context.container, '0007');
const delayedSubmit = context.container.querySelector('[data-pin-action="Submit"]');
pinNow = 2000;
delayedSubmit.onclick();
assert.equal(submitted, undefined, 'An elapsed deadline rejects submission even when the timer has not run');
assert.match(context.container.children[0].textContent, /expired/);
assert.equal(context.container.querySelectorAll('button').length, 1, 'Only cancellation remains after elapsed-time expiry');
context.container.querySelector('[data-pin-action="Cancel"]').onclick();

pinNow = 3000;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6,lifetimeMs:1000}, submit)', context);
enterPadPIN(context.container, '0007', true);
typePIN(context.container.children[1], '0007');
pinNow = 4000;
context.container.querySelector('[data-pin-action="Submit"]').onclick();
assert.equal(submitted, undefined, 'Delayed timers cannot extend a two-entry PIN confirmation');
assert.match(context.container.children[0].textContent, /expired/);
context.container.querySelector('[data-pin-action="Cancel"]').onclick();
assert.equal(context.container.children.length, 0, 'Expired confirmation still disposes its entire wrapper');

// The confirmation deadline can also elapse between the keypad action and its callback.
pinNow = 5000;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6,lifetimeMs:1000}, submit)', context);
enterPadPIN(context.container, '0007', true);
typePIN(context.container.children[1], '0007');
let pinClockReads = 0;
PINTestDate.now = () => pinClockReads++ === 0 ? 5999 : 6000;
context.container.querySelector('[data-pin-action="Submit"]').onclick();
assert.equal(submitted, undefined, 'Confirmation rechecks the shared deadline before accepting a matching PIN');
assert.match(context.container.children[0].textContent, /expired/);
context.container.querySelector('[data-pin-action="Cancel"]').onclick();
PINTestDate.now = () => pinNow;
context.Date = nativePINDate;

// Disposal is idempotent, and events queued for an old control cannot clear its successor.
const oldCancellations = cancellations;
vm.runInContext('var oldPad = mountPINPad(container, {pinMinLength:4,pinMaxLength:6,onCancel:cancel}, submit)', context);
const oldCancel = context.container.querySelector('[data-pin-action="Cancel"]');
vm.runInContext('oldPad.destroy(); pad = mountPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
oldCancel.onclick();
vm.runInContext('oldPad.destroy(); oldPad.expire()', context);
assert.equal(cancellations, oldCancellations, 'Detached cancellation cannot invoke the previous challenge callback');
assert(context.container.querySelector('.pin-pad__grid'), 'Repeated old cleanup leaves the current keypad intact');
typePIN(context.container, '0007');
context.container.querySelector('[data-pin-action="Submit"]').onclick();
assert.equal(submitted, '0007', 'The successor keypad remains usable');
vm.runInContext('pad.destroy()', context);

submitted = undefined;
vm.runInContext('oldPad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit)', context);
enterPadPIN(context.container, '0007', true);
vm.runInContext('oldPad.destroy(); pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6}, submit); oldPad.destroy()', context);
assert(context.container.querySelector('.pin-pad__grid'), 'Repeated old confirmation cleanup leaves its successor intact');
enterPadPIN(context.container, '0082', true);
enterPadPIN(context.container, '0082', true);
assert.equal(submitted, '0082');

// Returning to the window expires stale input before interaction, and page exit cleans expired confirmation too.
const pinFocusListeners = new Set();
const pinExitListeners = new Set();
context.window = {
    addEventListener(name, callback) {
        (name === 'focus' ? pinFocusListeners : pinExitListeners).add(callback);
    },
    removeEventListener(name, callback) {
        (name === 'focus' ? pinFocusListeners : pinExitListeners).delete(callback);
    }
};
context.Date = PINTestDate;
pinNow = 7000;
vm.runInContext('pad = mountConfirmedPINPad(container, {pinMinLength:4,pinMaxLength:6,lifetimeMs:1000}, submit)', context);
enterPadPIN(context.container, '0007', true);
pinNow = 8000;
for (const listener of [...pinFocusListeners]) {
    listener();
}
assert.match(context.container.children[0].textContent, /expired/);
for (const listener of [...pinExitListeners]) {
    listener();
}
assert.equal(context.container.children.length, 0, 'Page exit removes the expired confirmation wrapper');
assert.equal(pinFocusListeners.size + pinExitListeners.size, 0, 'Disposed confirmation releases all lifetime handlers');
context.Date = nativePINDate;
console.log('PIN delayed-timer and stale-control lifecycle tests passed');
