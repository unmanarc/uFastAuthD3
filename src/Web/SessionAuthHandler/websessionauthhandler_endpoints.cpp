#include "websessionauthhandler_endpoints.h"

#include <Mantids30/DataFormat/JWT/jwt.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Core/Helpers/random.h>
#include <Mantids30/Runtime/Logs/applog.h>
#include <Mantids30/Runtime/Logs/loglevels.h>
#include <Mantids30/Protocol/HTTP/hdr_cookie.h>
#include <Mantids30/Protocol/HTTP/httpv1_base.h>
#include <Mantids30/Protocol/HTTP/rsp_status.h>

#include <boost/algorithm/string.hpp>
#include <algorithm>
#include <ctime>
#include <string>

#include "IdentityManager/ds_authentication.h"
#include "globals.h"
#include <Mantids30/Server/WebRESTFul/api_options_handler.h>
#include "Web/AccountImages/accountimages_endpoints.h"

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;
using namespace Mantids30::DataFormat;

void WebSessionAuthHandler_Endpoints::addEndpoints(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    addEndpoints_ProfileImages(endpoints);

    endpoints->addEndpoint(HTTP::Method::_GET, "getLogoutCallbackURL", SecurityRequirements::NONE, {}, nullptr, &getLogoutCallbackURL);
    endpoints->addEndpoint(HTTP::Method::_POST, "refreshAccessToken", SecurityRequirements::NONE, {}, nullptr, &refreshAccessToken);            // Using refresh token auth.
    endpoints->addEndpoint(HTTP::Method::_GET, "getApplicationPublicData", SecurityRequirements::NONE, {}, nullptr, &getApplicationPublicData); // Using refresh token auth.
    endpoints->addEndpoint(HTTP::Method::_GET, "getUserPublicData", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &getUserPublicData);    // Using refresh token auth.
    endpoints->addEndpoint(HTTP::Method::_POST, "logout", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &appLogout);
    endpoints->addEndpoint(HTTP::Method::_POST, "callback", SecurityRequirements::NONE, {}, nullptr, &callback);
    endpoints->setEndpointOptions("callback", OptionsHandlerConfig().insertAllowedOrigin(Globals::pConfig.get<std::string>("AppVars.LoginPortalURL", "")).setAllowCredentials(true));
}

HTTP::Status::Code WebSessionAuthHandler_Endpoints::handleRetokenizeHTML(const std::string &urlPostfix, HTTPv1_Base::Request *request, HTTPv1_Base::Response *response, const std::shared_ptr<void> &,
                                                                         const SessionInfo *sessionInfo)
{
    std::string page;
    page = R"(
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Refreshing Session</title>
    <style>
        *, *::before, *::after {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        html, body {
            height: 100%;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background-color: #e8e8e8;
        }

        body {
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .card {
            background: #ffffff;
            border-radius: 12px;
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.2);
            padding: 48px 56px;
            text-align: center;
            max-width: 420px;
        }

        .spinner {
            width: 48px;
            height: 48px;
            margin: 0 auto 24px;
            border: 4px solid #e0e0e0;
            border-top-color: #757575;
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }

        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        h1 {
            font-size: 1.5rem;
            font-weight: 400;
            color: #424242;
            margin-bottom: 8px;
        }

        p {
            font-size: 0.95rem;
            color: #757575;
        }
    </style>
    <script src="../assets/js/auth.js" type="text/javascript"></script>
    <script>
        retokenizeAccessToken();
    </script>
</head>
<body>
    <main class="card">
        <div class="spinner"></div>
        <h1>Refreshing Session</h1>
        <p>A new access token is being generated. Please wait...</p>
    </main>
</body>
</html>
)";

    std::string currentOrigin = request->getHeaderOption("Origin");
    LOG_APP->log2(__func__, "", request->networkClientInfo.REMOTE_ADDR, Logs::LogLevel::DEBUG, "Retokenization requested from origin '%s'", currentOrigin.c_str());
    response->content.writer()->writeString(page);
    response->setContentType("text/html");
    return HTTP::Status::Code::S_200_OK;
}

/**
 * @brief Validate a refresh token and its current account and session authorization.
 * @param refreshTokenStr Serialized refresh token; never included in diagnostics.
 * @param outData Receives validated token data on success.
 * @param outErrorMessage Receives the public failure message.
 * @param outErrorType Receives the failure category used to select the HTTP status.
 * @return True only when the token, account and session are valid.
 */
bool WebSessionAuthHandler_Endpoints::validateAndDecodeRefreshToken(const std::string &refreshTokenStr, RefreshTokenData &outData, std::string &outErrorMessage, std::string &outErrorType)
{
    const char *functionName = __func__;
    // Record every rejection here, including details that must not be exposed to clients.
    const auto reject = [&](const std::string &type, const std::string &message,
                            std::string_view app = {}, std::string_view user = {}, const std::string &detail = {})
    {
        outErrorType = type;
        outErrorMessage = message;
        LOG_APP->log1(functionName, user, Logs::LogLevel::SECURITY_ALERT,
                      "Refresh token rejected: error=%s, app='%s', reason=%s",
                      type.c_str(), std::string(app).c_str(), detail.empty() ? message.c_str() : detail.c_str());
        return false;
    };

    if (refreshTokenStr.empty())
    {
        return reject("invalid_refresher", "Refresh token cookie is missing or empty.");
    }

    // Unverified claims are used only to select the validator, never to authorize a user.
    JWT::Token refreshTokenNoVerified;
    if (!JWT::decodeNoVerify(refreshTokenStr, &refreshTokenNoVerified))
    {
        return reject("invalid_jwt", "Invalid JWT format detected in the provided refresh token.");
    }

    std::string refreshTokenApp(DataFormat::JSON::ASSTRING_D(refreshTokenNoVerified.getClaim("app"), ""));
    std::string tokenType(DataFormat::JSON::ASSTRING_D(refreshTokenNoVerified.getClaim("type"), ""));
    if (tokenType != "refresher")
    {
        return reject("invalid_token", "This is not a Refresher Token.", refreshTokenApp);
    }
    if (refreshTokenApp.empty())
    {
        return reject("invalid_token", "Refresh token contains invalid or missing claims.");
    }

    IdentityManager *identityManager = Globals::getIdentityManager();
    ApplicationAuthSettings tokenProps = identityManager->applications->getAuthSettingsFromApplication(refreshTokenApp);
    if (tokenProps.appName != refreshTokenApp)
    {
        return reject("internal_error", "Configuration error: Application mismatch.", refreshTokenApp);
    }

    const auto validator = identityManager->applications->getAppJWTValidator(refreshTokenApp);
    if (!validator)
    {
        return reject("invalid_app", "No JWT validator found for application.", refreshTokenApp);
    }

    JWT::Token refreshTokenVerified;
    JWT::VerifyError verifyError = JWT::VerifyError::NONE;
    if (!validator->verify(refreshTokenStr, &refreshTokenVerified, &verifyError))
    {
        return reject("invalid_token", "Failed to verify refresh token.", refreshTokenApp, {},
                      Mantids30::DataFormat::JWT::verifyErrorToString(verifyError));
    }

    const std::string_view refreshTokenUser = refreshTokenVerified.getSubject();
    const std::string invalidSessionMessage = "The session or account application access is no longer valid.";
    if (refreshTokenUser.empty() || refreshTokenVerified.getJwtId().empty())
    {
        return reject("invalid_refresher", invalidSessionMessage, refreshTokenApp, refreshTokenUser,
                      "Verified refresh token is missing its subject or token ID.");
    }

    // A valid signature cannot restore a closed session or revoked account access.
    AuthenticationResult reason = AuthenticationResult::UNAUTHENTICATED;
    if (!identityManager->isAccountActiveAndValidForApp(refreshTokenUser, refreshTokenApp, reason, true))
    {
        return reject("invalid_refresher", invalidSessionMessage, refreshTokenApp, refreshTokenUser,
                      authResultToString(reason));
    }
    if (!identityManager->authController->isApplicationSessionActive(refreshTokenUser, refreshTokenApp, refreshTokenVerified.getJwtId()))
    {
        return reject("invalid_refresher", invalidSessionMessage, refreshTokenApp, refreshTokenUser,
                      "No matching open, unexpired application session was found.");
    }

    outData.app = refreshTokenApp;
    outData.user = refreshTokenUser;
    outData.jwtId = refreshTokenVerified.getJwtId();
    outData.slotIds = DataFormat::JSON::toUInt32Set(refreshTokenVerified.getClaim("slotIds"));
    outData.useEmbeddedInPortalAuthentication = DataFormat::JSON::ASBOOL_D(refreshTokenVerified.getClaim("useEmbeddedInPortalAuthentication"), false);
    outData.tokenProps = tokenProps;

    return true;
}

/** @brief Return account details and the remaining access-token lifetime for browser initialization. */
WebSessionAuthHandler_Endpoints::APIReturn WebSessionAuthHandler_Endpoints::getUserPublicData(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string_view userUUID = request.jwtToken->getSubject();

    IdentityManager *identityManager = Globals::getIdentityManager();

    // 1. Get all login identifiers (account names) for this user
    std::set<std::string> accountNames = identityManager->accounts->getAccountNamesByAccountUUID(userUUID);
    boost::json::array loginsArray{};
    for (const auto &name : accountNames)
    {
        loginsArray.push_back(boost::json::string_view(name));
    }

    return boost::json::value{
        // Use the authenticated token's remaining lifetime, never its original duration.
        {"maxAge",            std::max<int64_t>(0, static_cast<int64_t>(request.jwtToken->getExpirationTime()) - static_cast<int64_t>(time(nullptr)))},
        {"logins",            loginsArray},
        // 2-4. Get the display name from the identity manager
        {"displayName",       identityManager->accounts->getAccountDisplayName(userUUID)},
        // 5. Account expiration information
        {"accountExpiration", identityManager->accounts->getAccountExpirationTime(userUUID)},
        // 6. Account creation time
        {"accountCreation",   identityManager->accounts->getAccountCreationTime(userUUID)},
    };
}

WebSessionAuthHandler_Endpoints::APIReturn WebSessionAuthHandler_Endpoints::getApplicationPublicData(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string refreshTokenStr = request.clientRequest->getCookies()->getSubVar("RefreshToken");
    RefreshTokenData tokenData;
    std::string errorMsg;
    std::string errorType;

    // 3. Delegar la validación y decodificación
    if (!validateAndDecodeRefreshToken(refreshTokenStr, tokenData, errorMsg, errorType))
    {
        // Determinar el código HTTP basado en el tipo de error
        HTTP::Status::Code status = HTTP::Status::Code::S_401_UNAUTHORIZED;
        if (errorType == "internal_error")
        {
            status = HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR;
            errorMsg = authResultToString(AuthenticationResult::INTERNAL_ERROR);
        }
        // The validator records the security event; retain request context at debug level.
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::DEBUG, "%s", errorMsg.c_str());
        return {status, errorType, errorMsg};
    }

    // 4. Validar API Key usando la app extraída del token
    if (!validateAPIKey(tokenData.app, response, request, authClientDetails))
    {
        return response;
    }

    boost::json::object appObj{
        {"name",        tokenData.app},
        {"description", Globals::getIdentityManager()->applications->getApplicationDescription(tokenData.app)},
    };
    return boost::json::value{
        {"loginMode", tokenData.useEmbeddedInPortalAuthentication ? "EMBEDDED" : "DOMAIN"},
        {"app",       std::move(appObj)},
        {"session",   tokenData.tokenProps.sessionConfiguration},
    };
}

// TODO: manage errors?
bool WebSessionAuthHandler_Endpoints::validateAPIKey(const std::string &app, APIReturn &response, const RequestContext &request, ClientDetails &authClientDetails)
{
    IdentityManager *identityManager = Globals::getIdentityManager();

    // Check if the token generation is called within the app context:
    std::string apiKey = request.clientRequest->headers.getOptionValueStringByName("x-api-key");

    // Check if the token generation is called within the app context:
    std::string dbApiKey = identityManager->applications->getApplicationAPIKey(app);

    if (dbApiKey.empty())
    {
        LOG_APP->log2(__func__,
                      request.jwtToken->getSubject(),
                      authClientDetails.ipAddress,
                      Logs::LogLevel::SECURITY_ALERT,
                      "Application '%s' does not exist. Pre-Auth JWT Token signature may be compromised!! Change immediately!",
                      app.c_str());
        response.setError(HTTP::Status::Code::S_400_BAD_REQUEST,
                          "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::BAD_PARAMETERS)),
                          authResultToString(AuthenticationResult::BAD_PARAMETERS));
        return false;
    }

    if (dbApiKey != apiKey)
    {
        LOG_APP->log2(__func__,
                      request.jwtToken->getSubject(),
                      authClientDetails.ipAddress,
                      Logs::LogLevel::SECURITY_ALERT,
                      "Application '%s' does not match the web application API Key. Attack or misconfiguration?",
                      app.c_str());
        response.setError(HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "Not Found.");
        return false;
    }

    return true;
}

std::string WebSessionAuthHandler_Endpoints::signApplicationToken(JWT::Token &accessToken, const ApplicationAuthSettings &appAuthSettings)
{
    std::string appName (DataFormat::JSON::ASSTRING_D(accessToken.getClaim("app"), ""));
    std::shared_ptr<Mantids30::DataFormat::JWT> signingJWT = Globals::getIdentityManager()->applications->getAppJWTSigner(appName);
    if (!signingJWT)
    {
        return {};
    }
    return signingJWT->signFromToken(accessToken, false);
}
