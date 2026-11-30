#include "websessionauthhandler_serverimpl.h"
#include "config.h"
#include "defs.h"
#include "globals.h"
#include "websessionauthhandler_endpoints.h"

#include <Mantids30/ConfigBuilder/Server_WebRESTFul/config_builder.h>
#include <Mantids30/Server/WebRESTFul/engine.h>

#include <boost/algorithm/string/predicate.hpp>
#include <memory>

// Imported namespaces are shortened and grouped for better readability
using namespace Mantids30;
using namespace Mantids30::Network;
using namespace Mantids30::Network::Sockets;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Runtime;

bool JWTDynamicTokenValidatorFunction(const std::string &accessTokenStr, std::string_view xAPIKeyStr, Mantids30::DataFormat::JWT::Token *accessToken)
{
    IdentityManager *identityManager = Globals::getIdentityManager();

    std::string appNameStr = identityManager->applications->getApplicationNameByAPIKey(xAPIKeyStr);

    // Now, search the application by the x-api-key:
    if (appNameStr.empty())
    {
        // app key not found...
        LOG_APP->log1(__func__, "", Logs::LogLevel::SECURITY_ALERT, "Invalid API key provided to the dynamic validator. Application not found.");
        return false;
    }

    ApplicationAuthSettings tokenProps = identityManager->applications->getAuthSettingsFromApplication(appNameStr);
    std::shared_ptr<Mantids30::DataFormat::JWT> validator = identityManager->applications->getAppJWTValidator(appNameStr);

    // Missing or unsupported application keys must reject authentication safely.
    if (!validator)
    {
        LOG_APP->log1(__func__, "", Logs::LogLevel::ERROR,
                      "JWT validation unavailable for application '%s': missing or unsupported validation configuration.", appNameStr.c_str());
        return false;
    }

    Mantids30::DataFormat::JWT::VerifyError verifyError = Mantids30::DataFormat::JWT::VerifyError::NONE;
    if (!validator->verify(accessTokenStr, accessToken, &verifyError))
    {
        LOG_APP->log1(__func__, "", Logs::LogLevel::SECURITY_ALERT, "Invalid Signature for JWT Token at app %s. Reason: %s",
                      appNameStr.c_str(), Mantids30::DataFormat::JWT::verifyErrorToString(verifyError).c_str());
        return false;
    }

    if (DataFormat::JSON::ASSTRING_D(accessToken->getClaim("app"), "") != appNameStr)
    {
        LOG_APP->log1(__func__, "", Logs::LogLevel::SECURITY_ALERT, "JWT Token missing app name %s.", appNameStr.c_str());
        return false;
    }

    if (DataFormat::JSON::ASSTRING_D(accessToken->getClaim("type"), "") != "access")
    {
        LOG_APP->log1(__func__, "", Logs::LogLevel::SECURITY_ALERT, "JWT Token missing app name %s.", appNameStr.c_str());
        return false;
    }

    return true;
}

// The app proxied the /auth to this service, so the origin should be what we define in the DB.
bool dynOriginValidatorFunction(const std::string &origin, const std::string &xAPIKeyStr, const std::set<std::string> &configPermittedAPIOrigins)
{
    IdentityManager *identityManager = Globals::getIdentityManager();

    std::string appNameStr = identityManager->applications->getApplicationNameByAPIKey(xAPIKeyStr);

    std::set<std::string> origins = Globals::getIdentityManager()->applications->listWebLoginOriginUrlsFromApplication(appNameStr);

    return origins.count(origin);
}

bool dynCallbackOriginValidator(const std::string &requestOrigin, const std::string &xAPIKeyStr, const std::set<std::string> &permittedCallbackOrigins)
{
    // the xAPIKeyStr is generated from the proxy, not from the user. So, if you come straight without the proxy, you wont be able to access the callback.
    std::string appName = Globals::getIdentityManager()->applications->getApplicationNameByAPIKey(xAPIKeyStr);

    if (appName.empty())
    {
        LOG_APP->log2(__func__, "", "", Logs::LogLevel::SECURITY_ALERT, "Invalid API key provided. Application not found. (callback)");
        return false;
    }

    std::optional<IdentityManager::Applications::ApplicationAttributes> attribs = Globals::getIdentityManager()->applications->getApplicationAttributes(appName);

    if (!attribs.has_value())
    {
        LOG_APP->log2(__func__, "", "", Logs::LogLevel::SECURITY_ALERT, "Failed to obtain the application attributes from app %s", appName.c_str());
        return false;
    }

    if (!attribs->useEmbeddedInPortalAuthentication)
    {
        // Use the original (config) permitted Callback Origins
        return permittedCallbackOrigins.count(requestOrigin);
    }
    else
    {
        // Using embedded auth, the origin should be the same app URLs. (login website)
        std::set<std::string> origins = Globals::getIdentityManager()->applications->listWebLoginOriginUrlsFromApplication(appName);
        return origins.find(requestOrigin) != origins.end();
    }
}

bool WebSessionAuthHandler_ServerImpl::createService()
{
    boost::property_tree::ptree config = Globals::pConfig;

    try
    {
        config = config.get_child("WebSessionAuthHandlerService");
    }
    catch (boost::property_tree::ptree_error &e)
    {
        LOG_APP->log0(__func__, Logs::LogLevel::INFO, "Configuration error: WebSessionAuthHandlerService not found: %s", e.what());
        return false;
    }

    Mantids30::Server::WebRESTFul::Engine *webSessionAuthHandlerServer = ConfigBuilder::Server_WebRESTFul::Builder::createRESTfulEngine(config, LOG_APP, LOG_RPC, "Web Session Auth Handler", IAM_LOGINPORTAL_DEF_WEBROOTDIR,
                                                                                                        ConfigBuilder::Server_WebRESTFul::REST_ENGINE_NOCONFIG_JWT, Globals::getAppVars());

    if (!webSessionAuthHandlerServer)
    {
        return false;
    }

    // Handle the login function for APP personalized site:
    webSessionAuthHandlerServer->config.dynamicRequestHandlersByRoute.push_back(
        {"/retokenize", {&WebSessionAuthHandler_Endpoints::handleRetokenizeHTML, nullptr}});

    // Set the software version:
    webSessionAuthHandlerServer->config.setSoftwareVersion(atoi(PROJECT_VER_MAJOR), atoi(PROJECT_VER_MINOR), atoi(PROJECT_VER_PATCH), "a");

    // Specific JWT Token Validator given an API Key specifying the APP
    webSessionAuthHandlerServer->config.dynamicTokenValidator = JWTDynamicTokenValidatorFunction;

    // Specific origin validator given the Origin: and an API Key specifying the APP
    webSessionAuthHandlerServer->config.dynamicOriginValidator = dynOriginValidatorFunction;

    // Specific callback origin validator given the Origin: and an API Key specifying the APP
    webSessionAuthHandlerServer->config.dynamicLoginCallbackOriginValidator = dynCallbackOriginValidator;

    // Setup the methods handler for version 1:
    webSessionAuthHandlerServer->endpointsHandler[1] = std::make_shared<Mantids30::Server::WebRESTFul::RESTful::Endpoints>();

    // This will validate the JWT, the app should match with this:
    webSessionAuthHandlerServer->config.appName = "_";

    // Add authentication methods
    WebSessionAuthHandler_Endpoints::addEndpoints(webSessionAuthHandlerServer->endpointsHandler[1]);

    webSessionAuthHandlerServer->startInBackground();

    for (const std::shared_ptr<Sockets::Socket_Stream> &i : webSessionAuthHandlerServer->getListenerSockets())
    {
        LOG_APP->log0(__func__, Logs::LogLevel::INFO, "Web Session Auth Handler Service Listening @%s", i->getLastBindAddress().c_str());
    }

    return true;
}
