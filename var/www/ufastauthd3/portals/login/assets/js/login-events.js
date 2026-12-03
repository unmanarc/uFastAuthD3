// ============================================================
// Login Events - Event handlers and page initialization
// ============================================================

/** @brief Present application branding with safe text and the product logo as a fallback. */
function renderLoginBranding(app) {
    // Internal application IDs are used for authentication only, never as display labels.
    const displayName = app.description || 'Application';
    const branding = app.branding || {};
    const logo = document.getElementById('applicationLoginLogo');
    const mark = document.getElementById('loginBrandMark');
    mark.hidden = false;
    logo.alt = displayName + ' logo';
    logo.addEventListener('load', function () {
        mark.hidden = logo.naturalWidth > 0;
    });
    logo.addEventListener('error', function () {
        mark.hidden = false;
    });
    applicationBrandingUI.setLogo(logo, branding.logo);

    const icon = document.getElementById('applicationLoginIcon');
    icon.hidden = !applicationBrandingUI.isImageURL(branding.icon);
    icon.replaceChildren(applicationBrandingUI.createIcon(branding.icon));
    document.getElementById('appDescription').textContent = displayName;
    document.title = displayName + ' · Sign in';

    if (applicationBrandingUI.isImageURL(branding.icon)) {
        const favicon = document.createElement('link');
        favicon.rel = 'icon';
        favicon.href = branding.icon;
        document.head.append(favicon);
    }
}

/** @brief Load public application settings before enabling authentication forms. */
$(document).ready(async function () {
    if (urlParams.get('registration') === 'expired') {
        document.getElementById('registrationExpiredNotice').hidden = false;
        const clean = new URL(window.location.href);
        clean.searchParams.delete('registration');
        window.history.replaceState(null, '', clean);
    }
    let loginSettings;
    try {
        // The application proxy supplies its API key; domain login selects by ID.
        const query = encodeURIComponent(JSON.stringify({ app: urlParams.get('app') || '' }));
        const response = await fetch('api/v1/getApplicationLoginPublicData?' + query, { cache: 'no-store' });
        if (!response.ok) {
            throw new Error('Unable to load sign-in settings');
        }
        loginSettings = await response.json();
    } catch (error) {
        updateTextMessage('Unable to load sign-in settings. Please try again.');
        $('#retryLoginSettings').removeClass('d-none');
        return;
    }

    // Keep password visibility local to each field and expose the toggle state.
    $('[data-password-target]').on('click', function () {
        const input = document.getElementById(this.dataset.passwordTarget);
        const visible = input.type === 'password';
        input.type = visible ? 'text' : 'password';
        this.setAttribute('aria-pressed', String(visible));
        this.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
        $(this).find('i').toggleClass('fa-eye', !visible).toggleClass('fa-eye-slash', visible);
    });

    // Focus on username input when the page loads
    $("#username").focus();

    setFieldPrompt('username', 'Please enter your username');

    const loggedInGETParam = urlParams.get('loggedIn');

    if (loggedInGETParam === "false") {
        // Remove the 'loggedIn' parameter from the URL
        const newUrlSearchParams = new URLSearchParams(window.location.search);
        newUrlSearchParams.delete('loggedIn');
        window.history.replaceState(null, '', `${window.location.pathname}?${newUrlSearchParams.toString()}${window.location.hash}`);
        loggedInGETParsedParam = false;
    }

    if (!loginSettings.app.name) {
        // Override appName to IAM_USRPORTAL
        window.location.href = "./?app=IAM_USRPORTAL";
        return;
    }
    if (loginSettings.registrationEnabled === true) {
        $('#registrationLink').attr('href', 'register.html' + window.location.search);
        $('#registrationLinkContainer').prop('hidden', false);
    }
    appName = loginSettings.app.name;
    renderLoginBranding(loginSettings.app);

    // Set default "Keep me signed in" state based on session cookie configuration
    // If session cookies are used by default, user stays logged in automatically, so unchecked
    // If session cookies are NOT used by default, check it so user can choose to stay signed in
    const useSessionCookiesByDefault = loginSettings.app.session.useSessionCookiesByDefault;
    $("#keepAuthenticated").prop("checked", !useSessionCookiesByDefault);

    // Validate if 'redirectURI' exists and is a valid base64 string
    if (!encodedRedirectURI) {
        decodedRedirectURI = "";
    } else {
        try {
            decodedRedirectURI = atob(encodedRedirectURI);
        } catch (error) {
            updateTextMessage('ERROR: Invalid redirect URI.');
            $("#usernameForm").addClass("d-none");
            return;
        }
    }

    if (!configureLoginIdentifierValidation(loginSettings.loginIdentifierPatterns)) {
        showError('Unable to load valid sign-in rules. Please try again.');
        $('#retryLoginSettings').removeClass('d-none');
        return;
    }

    $('#usernameForm :input').prop('disabled', false);
    $('#username').focus();

    // Load refresh token from cookie and validate session
    cachedCookieData = parseLoginCookie();
    if (cachedCookieData) {
        // Instead of immediately showing "Already logged in", validate the session first
        // by calling /api/v1/token with mock: true to check if authentication is complete
        validateSessionAndShowScreen();
        // Start monitoring the cookie in background (cookie exists, detect if it disappears)
        startCookieMonitor(true);
    } else {
        // No cookie, start monitoring to detect if a cookie appears
        startCookieMonitor(false);
    }

    // ============================================================
    // Form Submission Handlers
    // ============================================================

    // Event listener for username submission
    $("#usernameForm").on("submit", function (e) {
        e.preventDefault();
        if (!document.getElementById('username').reportValidity()) {
            return;
        }
        const username = $("#username").val();
        // Capture the "Keep me signed in" state as a readonly session variable
        sessionKeepAuthenticated = $("#keepAuthenticated").is(":checked");
        $("#usernameForm").addClass("d-none");
        initializeAuthentication(username);
    });

    // Event listener for generic password submission
    $("#genericPasswordForm").on("submit", function (e) {
        e.preventDefault();
        const username = $("#username").val();
        const schemeId = $("#currentSchemeId").val();
        const password = $("#genericPassword").val();

        authorizeCredential(username, schemeId, password);
    });

    // Event listener for OTP submission
    $("#otpForm").on("submit", function (e) {
        e.preventDefault();
        const username = $("#username").val();
        const schemeId = $("#currentSchemeId").val();
        const otp = $("#otp").val();

        authorizeCredential(username, schemeId, otp);
    });

    // ============================================================
    // Change Password Screen Handlers
    // ============================================================

    $("#changePasswordSubmitBtn").on("click", function (e) {
        e.preventDefault();
        submitChangePassword();
    });

    $("#changePasswordCancelBtn").on("click", function (e) {
        e.preventDefault();
        cancelChangePassword();
    });

    // Change OTP button handlers
    $("#changeOtpSubmitBtn").on("click", function (e) {
        e.preventDefault();
        submitChangeOTP();
    });

    $("#changeOtpCancelBtn").on("click", function (e) {
        e.preventDefault();
        cancelChangeOTP();
    });

    // Handle Enter key in change password fields
    $("#changeNewPassword").on("keypress", function (e) {
        if (e.which === 13) {
            e.preventDefault();
            $("#changeConfirmPassword").focus();
        }
    });

    $("#changeConfirmPassword").on("keypress", function (e) {
        if (e.which === 13) {
            e.preventDefault();
            submitChangePassword();
        }
    });

    // Handle Enter key in change OTP field
    $("#changeOtpVerificationCode").on("keypress", function (e) {
        if (e.which === 13) {
            e.preventDefault();
            submitChangeOTP();
        }
    });
});
