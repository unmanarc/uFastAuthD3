// ============================================================
// Login Auth - Main authentication flow
// ============================================================

let activePINPad = null;
/** @brief Bound browser input lifetime by both local timeout and the existing signed challenge. */
function pinChallengeOptions() {
    const options = {...currentSlot.details, onCancel: logout, expiredCancelLabel: 'Start again'};
    if (transientToken) {
        try {
            const payload = JSON.parse(atob(transientToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
            options.lifetimeMs = Math.max(1, Math.min(60000, payload.exp * 1000 - Date.now()));
        } catch (error) {
            options.lifetimeMs = 1;
        }
    }
    return options;
}


/** @brief Drop the previous PIN challenge and all input state. */
function clearPINChallenge() {
    if (activePINPad) {
        activePINPad.destroy();
        activePINPad = null;
    }
    $('#pinChallenge').remove();
}
let currentSlot = null;
let transientToken = null;
let cachedLastAuthorizeResponse = null;

/**
 * Initialize authentication flow using preAuthorize API
 */
function initializeAuthentication(username) {
    setLoginAccount('');
    updateTextMessage('Finding your sign-in options…');
    $.ajax({
        url: "api/v1/preAuthorize",
        type: "POST",
        contentType: "application/json",
        data: JSON.stringify({
            accountName: username,
            app: appName,
            activity: "LOGIN"
        }),
        success: function (response) {
            const defaultSchemeIndex = response.defaultScheme;
            if (defaultSchemeIndex == null) {
                updateTextMessage('ERROR: No available authentication scheme found for this user.');
                $("#usernameForm").removeClass("d-none");
                return;
            }
            schemesAvailable = response.availableSchemes;

            currentScheme = response.availableSchemes[defaultSchemeIndex];
            currentSlot = currentScheme.firstSlot;
            transientToken = null;

            // Keep the current method visible as literal text for future scheme selection.
            $("#schemeDescription").text(currentScheme.description + " Authentication");
            $("#currentSchemeId").val(defaultSchemeIndex);
            setLoginAccount(username);
            showNextSlot();
        },
        error: function (xhr, status, error) {
            // Restore a usable form when lookup fails instead of leaving an empty card.
            $("#usernameForm").removeClass("d-none");
            showErrorWithXHR(xhr, status, error);
            $("#username").focus();
        }
    });
}

/**
 * Handle authorize/changeCredential response
 * @param {Object} response - The authorize/changeCredential response
 * @param {boolean} skipStrengthValidation - If true, skip local strength validation (used when user skips password change)
 */
function handleAuthorizeResponse(response, skipStrengthValidation) {
    if (response.mustChangeCredential === false) {
        // Password was accepted by server - now check strength locally
        var needStrengthChange = false;
        var pwFunc = currentSlot.details.passwordFunction;
        
        // Only check strength for password types (not OTP) and if not skipping
        if (pwFunc !== 5 && pwFunc !== 6 && !skipStrengthValidation) {
            var strengthValidator = null;
            if (currentSlot.details && currentSlot.details.strengthJSONValidator) {
                strengthValidator = currentSlot.details.strengthJSONValidator;
            }
            
            var currentPassword = $("#genericPassword").val();
            var username = $("#username").val();
            
            if (strengthValidator && strengthValidator.enabled && currentPassword) {
                var strengthResult = validatePasswordAgainstStrength('', currentPassword, strengthValidator, [username]);
                if (!allStrengthRequirementsMet(strengthResult)) {
                    // Password is weak - check actionOnFailure policy
                    var actionOnFailure = strengthValidator.actionOnFailure;
                    
                    if (actionOnFailure === 'NONE') {
                        // Continue login, no change screen
                    } else if (actionOnFailure === 'REQUIRE_WITH_SKIP') {
                        needStrengthChange = true;
                        window.canSkipPasswordChange = true;
                    } else if (actionOnFailure === 'FORCE') {
                        needStrengthChange = true;
                        window.canSkipPasswordChange = false;
                    }
                }
            }
        }
        
        if (needStrengthChange) {
            // Show change password screen due to weak password
            cachedLastAuthorizeResponse = response;
            cachedLastAuthorizeResponse.mustChangeCredential = false;
            hideAllScreens();
            showChangePasswordScreen();
            return;
        }
        
        // Continue normal flow
        cachedLastAuthorizeResponse = null;
        if (response.nextSlot === null) {
            loggedIn = true;
            updateTextMessage("Authenticated! Redirecting...");
            loadTokenAndRedirect();
        } else {
            currentSlot = response.nextSlot;
            showNextSlot();
        }
    } else if (response.mustChangeCredential === true) {
        // Server requires credential change
        cachedLastAuthorizeResponse = response;
        cachedLastAuthorizeResponse.mustChangeCredential = false;
        window.canSkipPasswordChange = (response.canSkipPasswordChange === true);
        
        // This credential that has just been authenticated, NEEDS to be changed.
        // don´t go to the next slot.
        var pwFunc = currentSlot.details.passwordFunction;
        if (pwFunc === 5) {
            hideAllScreens();
            showChangeOTPScreen();
        } else {
            hideAllScreens();
            showChangePasswordScreen();
        }
    }
}

/**
 * Send authorization request for each slot
 */
function authorizeCredential(username, schemeId, password) {
    if (currentSlot.details.passwordFunction === 6 && location.protocol !== 'https:') {
        clearPINChallenge();
        updateTextMessage('PIN authentication requires HTTPS.');
        return;
    }
    const forms = $("#genericPasswordForm, #otpForm");
    if (forms.attr('aria-busy') === 'true') {
        return;
    }
    forms.attr('aria-busy', 'true').find('button[type="submit"]').prop('disabled', true);
    updateTextMessage('Verifying your credentials…');
    $.ajax({
        url: "api/v1/authorize",
        type: "POST",
        contentType: "application/json",
        headers: {
            'Authorization': 'Bearer ' + transientToken
        },
        data: JSON.stringify({
            accountName: username,
            keepAuthenticated: sessionKeepAuthenticated,
            app: appName,
            schemeId: parseInt($("#currentSchemeId").val()),
            password: password,
            authMode: "MODE_PLAIN",
            currentSlotId: currentSlot.slotId,
            challengeSalt: ""
        }),
        success: function (response) {
            clearPINChallenge();
            transientToken = response.transientToken;
            handleAuthorizeResponse(response, false);
        },
        error: function (xhr, status, error) {
            if (currentSlot.details.passwordFunction === 6) {
                showNextSlot();
            }
            // Clear password and OTP fields on authorization error
            $("#genericPassword").val('').trigger('input');
            $("#otp").val('');
            // Show the error message
            showErrorWithXHR(xhr, status, error);
            loggedIn = false;
        },
        complete: function () {
            forms.attr('aria-busy', 'false').find('button[type="submit"]').prop('disabled', false);
        }
    });
}

/**
 * Hide all screens
 */
function hideAllScreens() {
    clearPINChallenge();
    $("#usernameForm").addClass("d-none");
    $("#genericPasswordForm").addClass("d-none");
    $("#otpForm").addClass("d-none");
    $("#authWaiting").addClass("d-none");
    $("#logoutForm").addClass("d-none");
    $("#changePasswordScreen").addClass("d-none");
    $("#changeOtpScreen").addClass("d-none");
}

/**
 * Update the content based on the current slot
 */
function showNextSlot() {
    clearPINChallenge();
    if (currentSlot == null) {
        updateTextMessage("Authenticated! Redirecting...");
        loadTokenAndRedirect();
        return;
    }

    // Update readonly "Keep me signed in" switches and labels on both forms
    $("#keepAuthenticatedPassword").prop("checked", sessionKeepAuthenticated);
    $("#keepAuthenticatedOtp").prop("checked", sessionKeepAuthenticated);

    const { description, passwordFunction } = currentSlot.details;

    if (passwordFunction === 6) {
        hideAllScreens();
        if (location.protocol !== 'https:') {
            updateTextMessage('PIN authentication requires HTTPS.');
            return;
        }
        const container = document.createElement('div');
        container.id = 'pinChallenge';
        document.querySelector('#genericPasswordForm').after(container);
        updateTextMessage(description || 'Enter PIN');
        activePINPad = mountPINPad(container, {...pinChallengeOptions(), hideTitle: true}, pin => {
            authorizeCredential($('#username').val(), $('#currentSchemeId').val(), pin);
        });
    } else if (passwordFunction === 5) {
        // OTP input
        $('#otpLabel').text(description || 'One-time code');
        setFieldPrompt('otp', 'Please enter your ' + (description || 'one-time code'));
        $("#genericPasswordForm").addClass("d-none");
        $("#otpForm").removeClass("d-none");
        $("#otp").focus();
    } else if ([1, 2].includes(passwordFunction)) {
        // Password input
        $('#credentialLabel').text(description || 'Password');
        setFieldPrompt('genericPassword', 'Please enter your ' + (description || 'password'));
        $("#otpForm").addClass("d-none");
        $("#genericPasswordForm").removeClass("d-none");
        $("#genericPassword").focus();
    } else {
        alert("Password function not implemented.");
    }
}
