#include <Mantids30/Runtime/Logs/loglevels.h>
#include <Mantids30/Protocol/HTTP/httpv1_base.h>
#include "websessionauthhandler_endpoints.h"
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/DataFormat/JSON/json.h>

#include <boost/algorithm/string/join.hpp>

#include "globals.h"

using namespace Mantids30;
using namespace Mantids30::DataFormat;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;
using namespace Mantids30::Protocol::HTTP;

// Receives the token from the Login Portal (Via proxy, this is why we receive the X-API-Key from the intermediate app), and then, we set the refresh/access token as cookies
APIReturn WebSessionAuthHandler_Endpoints::callback(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    IdentityManager *identityManager = Globals::getIdentityManager();

    // HTTP CLIENT VARS:
    std::string modeStr = request.clientRequest->getVarsBySource(Source::POST)->getStringValue("mode");

    if (modeStr == "logout")
    {
        // Receive the signal for logout
        // Logout is allowed from the LoginPortalURL (using origin validation)
        std::string allowedOrigin;
        allowedOrigin = Globals::pConfig.get<std::string>("AppVars.LoginPortalURL", "");
        if (request.clientRequest->getOrigin() != allowedOrigin)
        {
            LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Logout is not allowed from Origin='%s'.", request.clientRequest->getOrigin().c_str());
            return {HTTP::Status::Code::S_403_FORBIDDEN, "invalid_origin", "Invalid Origin."};
        }

        // We clear the logout cookies here and we proceed to reg the logout in the database.
        APIReturn result = appLogout(context, request, authClientDetails);
        Mantids30::Server::WebRESTFul::OptionsHandlerConfig options;
        options.insertAllowedOrigin(allowedOrigin);
        options.setAllowCredentials(true);
        options.configureAPIReturnOptionsHeaders(result, request.clientRequest->getOrigin());
        return result;
    }

    std::string accessTokenStr = request.clientRequest->getVarsBySource(Source::POST)->getStringValue("accessToken");
    std::string refreshTokenStr = request.clientRequest->getVarsBySource(Source::POST)->getStringValue("refreshToken");
    std::string redirectURIStr = request.clientRequest->getVarsBySource(Source::POST)->getStringValue("redirectURI");
    std::string xAPIKeyStr = request.clientRequest->getHeaderOption("x-api-key");

    // VARS:
    std::string appNameStr = identityManager->applications->getApplicationNameByAPIKey(xAPIKeyStr);

    // Now, search the application by the x-api-key:
    if (appNameStr.empty())
    {
        // app key not found...
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Invalid API key provided. Application not found.");
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "invalid_api_key", "The provided API key is invalid or unauthorized."};
    }

    ApplicationAuthSettings tokenProps = identityManager->applications->getAuthSettingsFromApplication(appNameStr);
    std::shared_ptr<Mantids30::DataFormat::JWT> validator = identityManager->applications->getAppJWTValidator(appNameStr);

    if (!validator)
    {
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::ERROR,
                      "Callback rejected: JWT validation unavailable for application '%s'.", appNameStr.c_str());
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "invalid_app", "Application JWT validation is unavailable."};
    }

    JWT::Token accessToken, refreshToken;
    JWT::VerifyError accessTokenError = JWT::VerifyError::NONE;
    JWT::VerifyError refreshTokenError = JWT::VerifyError::NONE;

    // Verify that the tokens are valid, if not, don't return the tokens.
    bool accessTokenValid = validator->verify(accessTokenStr, &accessToken, &accessTokenError);
    bool refreshTokenValid = validator->verify(refreshTokenStr, &refreshToken, &refreshTokenError);

    if (!accessTokenValid || !refreshTokenValid)
    {
        std::string logMessage = "Invalid JWT token(s) provided.";
        if (!accessTokenValid)
        {
            logMessage += " Access Token verification failed: ";
            logMessage += Mantids30::DataFormat::JWT::verifyErrorToString(accessTokenError);
        }
        if (!refreshTokenValid)
        {
            logMessage += " Refresh Token verification failed: ";
            logMessage += Mantids30::DataFormat::JWT::verifyErrorToString(refreshTokenError);
        }

        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, logMessage.c_str());
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "invalid_token", "The provided access/refresh token is invalid."};
    }

    // Verify the redirection... (VERY IMPORTANT)
    std::set<std::string> redirectURLS = identityManager->applications->listWebLoginAllowedRedirectURIsFromApplication(appNameStr);

    if (redirectURLS.count(redirectURIStr) == 0)
    {
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Redirect URI '%s' is not allowed for application '%s'.", redirectURIStr.c_str(), appNameStr.c_str());
        return {HTTP::Status::Code::S_403_FORBIDDEN, "invalid_redirect_uri", "The requested redirect URI is not authorized."};
    }

    if (refreshToken.getClaim("activity") == "LOGIN")
    {
        setupAccessTokenCookies(response, accessToken, tokenProps);
        setupRefreshTokenCookies(response, refreshToken, tokenProps);
    }
    else
    {
        // TODO: setup an activity cookie
    }

    // Redirect:
    response.redirectURL = redirectURIStr;
    return response;
}
