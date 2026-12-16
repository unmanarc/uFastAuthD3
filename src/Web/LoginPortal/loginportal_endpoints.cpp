#include "loginportal_endpoints.h"

#include <Mantids30/Protocol/HTTP/httpv1_base.h>
#include "globals.h"
#include <Mantids30/DataFormat/JSON/json.h>
#include <boost/json/value.hpp>

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;
using namespace Mantids30::DataFormat;

void LoginPortal_Endpoints::addEndpoints(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    // AUTHENTICATION FUNCTIONS:

    // Web triggered events:
    // TODO: cuando requiere JWT_COOKIE_AUTH implica que necesita validar que la aplicación sea la correcta (configurada)
    endpoints->addEndpoint(HTTP::Method::_POST, "preAuthorize", SecurityRequirements::NONE, {}, nullptr, &preAuthorize);

    endpoints->addEndpoint(HTTP::Method::_POST, "authorize", SecurityRequirements::NONE, {}, nullptr, &authorize);

    // Embedded direct token endpoint (all credentials in one request, no LPToken)
    endpoints->addEndpoint(HTTP::Method::_POST, "embedToken", SecurityRequirements::NONE, {}, nullptr, &embedToken);

    // Transform the current authentication to the app authentication...
    endpoints->addEndpoint(HTTP::Method::_POST, "token", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &token);

    // Logout only clear the cookie... it just does need a CSRF control method...
    endpoints->addEndpoint(HTTP::Method::_POST, "logout", SecurityRequirements::NONE, {}, nullptr, &logout);

    // Account registration:
    endpoints->addEndpoint(HTTP::Method::_POST, "getRegistrationChallenge", SecurityRequirements::NONE, {}, nullptr, &getRegistrationChallenge);
    endpoints->addEndpoint(HTTP::Method::_POST, "solveRegistrationChallenge", SecurityRequirements::NONE, {}, nullptr, &solveRegistrationChallenge);
    endpoints->addEndpoint(HTTP::Method::_GET, "getRegistrationData", SecurityRequirements::NONE, {}, nullptr, &getRegistrationData);
    endpoints->addEndpoint(HTTP::Method::_POST, "registerAccount", SecurityRequirements::NONE, {}, nullptr, &registerAccount);

    // When requested by an external webste, no CSRF challenge could be sent by an external website... So your access token will be used to authenticate the refreshal...
    // In this premise, the refresher cookie is not know by your website (so if your website leaks the data),
    //   will not leak the master authentication cookie (refresher token) that can go to any application under your name.
    //   so... with this accessToken, you can renew, but what if the accessToken is compromised? well...
    //   the only thing you want to do is to limit the amount of time of that access...
    //   then... we should implement some kind of anti-CSRF, tokens are discarded because they are in the same domain of the access token (the browser)
    //   and... what you can do is: to validate the origin/referer.

    // Post-authenticated API:
    //endpoints->addEndpoint(HTTP::Method::_POST, "retokenize", nullptr, SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &retokenize);
    endpoints->addEndpoint(HTTP::Method::_PUT, "changeCredential", SecurityRequirements::NONE, {}, nullptr, &changeCredential);
    endpoints->addEndpoint(HTTP::Method::_GET, "getApplicationLoginPublicData", SecurityRequirements::NONE, {}, nullptr, &getApplicationLoginPublicData);

    // Temporal tokens are also given trough an intermediate window...
    //endpoints->addEndpoint(HTTP::Method::_POST, "tempMFAToken", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr,&tempMFAToken);
}

/** @brief Return public login settings for the proxy application or requested application ID. */
LoginPortal_Endpoints::APIReturn LoginPortal_Endpoints::getApplicationLoginPublicData(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    boost::json::object result;
    // Get the identity manager from global settings to handle authentication.

    // Determine appName: prioritize x-api-key header, fallback to inputJSON "app" field
    std::string apiKey = request.clientRequest->getHeaderOption("x-api-key");
    std::string appName;
    if (!apiKey.empty())
    {
        appName = Globals::getIdentityManager()->applications->getApplicationNameByAPIKey(apiKey);
        if (appName.empty())
        {
            LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Invalid API key provided. Application not found.");
            return {HTTP::Status::Code::S_401_UNAUTHORIZED, "invalid_api_key", "The provided API key is invalid or unauthorized."};
        }
        result["mode"] = "EMBEDDED";
    }
    else
    {
        // Browser API calls use the engine's JSON GET query convention.
        appName = DataFormat::JSON::ASSTRING(*request.inputJSON, "app", "");
        result["mode"] = "DOMAIN";
    }


    ApplicationAuthSettings tokenProps = Globals::getIdentityManager()->applications->getAuthSettingsFromApplication(appName);

    boost::json::object session{
        {"useSessionCookiesByDefault", DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(tokenProps.tokensConfiguration, "accessToken"), "useSessionCookiesByDefault", true)},
    };
    boost::json::object app{
        {"name",        appName},
        {"description", Globals::getIdentityManager()->applications->getApplicationDescription(appName)},
        {"branding",    Globals::getIdentityManager()->applications->getApplicationBranding(appName).value_or(ApplicationBranding{}).toJSON()},
        {"session",     session},
    };

    result["app"] = std::move(app);
    // Expose only login validators, without private profile-field metadata.
    boost::json::array loginIdentifierPatterns;
    for (const auto &[name, field] : Globals::getIdentityManager()->accounts->listAccountDetailFields())
    {
        if (field.isLoginIdentifier && field.fieldType != "IMAGE")
        {
            loginIdentifierPatterns.emplace_back(std::string(field.getRegexpValidatorText()));
        }
    }
    result["loginIdentifierPatterns"] = std::move(loginIdentifierPatterns);
    result["registrationEnabled"] = Globals::pConfig.get<bool>("LoginPortal.Registration.AllowSelfRegistration", false);

    return boost::json::value(std::move(result));
}
