#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Runtime/Logs/loglevels.h>
#include <Mantids30/Protocol/HTTP/httpv1_base.h>
#include <boost/algorithm/string/join.hpp>

#include "Tokens/tokensmanager.h"
#include "globals.h"
#include "websessionauthhandler_endpoints.h"

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::DataFormat;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;

APIReturn WebSessionAuthHandler_Endpoints::refreshAccessToken(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string refreshTokenStr = request.clientRequest->getCookies()->getSubVar("RefreshToken");
    RefreshTokenData refreshTokenData;
    std::string errorMsg;
    std::string errorType;

    if (!validateAndDecodeRefreshToken(refreshTokenStr, refreshTokenData, errorMsg, errorType))
    {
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

    if (!validateAPIKey(refreshTokenData.app, response, request, authClientDetails))
    {
        return response;
    }

    JWT::Token newAccessToken;
    TokensManager::ApplicationTokenCommonParams params;
    params.refreshTokenId = refreshTokenData.jwtId;
    params.appAuthSettings = refreshTokenData.tokenProps;
    params.appName = refreshTokenData.app;
    params.jwtAccountName = refreshTokenData.user;
    params.slotIds = refreshTokenData.slotIds;

    TokensManager::configureApplicationAccessToken(newAccessToken, params);
    setupAccessTokenCookies(response, newAccessToken, refreshTokenData.tokenProps);

    Globals::getIdentityManager()->authController->updateApplicationAuthLogAccessTokenId(refreshTokenData.user,
                                                                                         refreshTokenData.app,
                                                                                         refreshTokenData.jwtId,
                                                                                         newAccessToken.getJwtId(),
                                                                                         newAccessToken.getExpirationTime());

    *response.responseJSON() = boost::json::object{
        {"maxAge", (newAccessToken.getExpirationTime() - time(nullptr))},
    };

    return response;
}
