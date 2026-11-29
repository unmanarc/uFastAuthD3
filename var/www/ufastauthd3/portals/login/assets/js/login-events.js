// ============================================================
// Login Events - Event handlers and page initialization
// ============================================================

/** @brief Load public application settings before enabling authentication forms. */
$(document).ready(async function () {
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

    updateTextMessage('Please enter your username');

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
    appName = loginSettings.app.name;
    const branding = loginSettings.app.branding || {};
    applicationBrandingUI.setLogo(document.getElementById('applicationLoginLogo'), branding.logo);
    if (applicationBrandingUI.isImageURL(branding.icon)) {
        const favicon = document.createElement('link');
        favicon.rel = 'icon';
        favicon.href = branding.icon;
        document.head.append(favicon);
    }

    // Set default "Keep me signed in" state based on session cookie configuration
    // If session cookies are used by default, user stays logged in automatically, so unchecked
    // If session cookies are NOT used by default, check it so user can choose to stay signed in
    const useSessionCookiesByDefault = loginSettings.app.session.useSessionCookiesByDefault;
    $("#keepAuthenticated").prop("checked", !useSessionCookiesByDefault);

    $("#appDescription").text(loginSettings.app.description).css("font-weight", "bold");
    document.title = loginSettings.app.description + " Login";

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
