#include "IdentityManager/ds_authentication.h"
#include "Tokens/tokensmanager.h"
#include "loginportal_endpoints.h"
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Runtime/Logs/loglevels.h>
#include <Mantids30/Protocol/HTTP/api_return.h>

#include "globals.h"

#include <cinttypes>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

using namespace Mantids30;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;
using namespace Mantids30::DataFormat;

// Validate user and get authorization flow:
APIReturn LoginPortal_Endpoints::preAuthorize(void *context, const Mantids30::Server::WebRESTFul::RESTful::RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    boost::json::value result;
    // Environment:
    IdentityManager *identityManager = Globals::getIdentityManager();
    std::shared_ptr<TransientAuthenticationContext> authContext = std::make_shared<TransientAuthenticationContext>();

    //  Configuration parameters:
    uint32_t loginAuthenticationTimeout = Globals::pConfig.get<uint32_t>("LoginPortal.AuthenticationTimeout", 300);

    // Input parameters:
    authContext->accountName = DataFormat::JSON::ASSTRING(*request.inputJSON, "accountName", ""); // ACCOUNT ID.
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activity", ""));     // APP ACTIVITY NAME.
    if (!identityManager->accounts->isValidLoginIdentifier(authContext->accountName))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_login_identifier", "Enter a valid username or login identifier."};
    }
    authContext->loadUUIDFromAccountName();

    // Account UUID
    std::optional<std::string> _accountUUID = Globals::getIdentityManager()->accounts->getAccountUUIDByAccountName(authContext->accountName);
    std::string accountUUID = _accountUUID.has_value() ? _accountUUID.value() : "745bedd8-dfb5-439d-811b-1ad0a8d14a32";

    // Determine appName: prioritize x-api-key header, fallback to inputJSON "app" field
    std::string apiKey = request.clientRequest->getHeaderOption("x-api-key");
    std::string appName;
    if (!apiKey.empty())
    {
        appName = identityManager->applications->getApplicationNameByAPIKey(apiKey);
        if (appName.empty())
        {
            LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Invalid API key provided. Application not found.");
            return {HTTP::Status::Code::S_401_UNAUTHORIZED, "invalid_api_key", "The provided API key is invalid or unauthorized."};
        }

        // Check if the application has embedded authentication enabled
        std::optional<IdentityManager::Applications::ApplicationAttributes> appAttrs = identityManager->applications->getApplicationAttributes(appName);
        if (!appAttrs.has_value())
        {
            LOG_APP->log2(__func__, appName, authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "Application attributes not found for app: %s", appName.c_str());
            return {HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "Application not found."};
        }
        if (!appAttrs.value().useEmbeddedInPortalAuthentication)
        {
            LOG_APP->log2(__func__, appName, authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT, "API key access attempted for non-embedded application. App: %s", appName.c_str());
            return {HTTP::Status::Code::S_403_FORBIDDEN, "security_error", "Application does not support embedded authentication via API key."};
        }
    }
    else
    {
        appName = DataFormat::JSON::ASSTRING(*request.inputJSON, "app", "");
    }

    if (!identityManager->applications->doesApplicationExist(appName))
    {
        return {HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "Invalid Application"};
    }

    if (!authContext->validateAndMerge_LPTokenIfExist(request.clientRequest->getCookie("LPToken"), response, request.jwtValidator))
    {
        // Invalid LPToken. (Relogin)
        return response;
    }

    if (activityName == "LOGIN")
    {
        result = identityManager->authController->getApplicableAuthenticationSchemesForAccount(IAM_LOGINPORTAL_APPNAME, activityName, accountUUID, authContext->authenticatedSlots);
    }
    else
    { // Activity from the application.
        result = identityManager->authController->getApplicableAuthenticationSchemesForAccount(appName, activityName, accountUUID, authContext->authenticatedSlots);
    }

    if (result.as_object()["defaultScheme"] == boost::json::value{})
    {
        // Member not found.
        return {HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "There is no Authentication Scheme Available."};
    }

    result.as_object()["loginAuthenticationTimeout"] = loginAuthenticationTimeout;

    response = APIReturn(result);
    response.cookiesMap["LPToken"].deleteCookie();
    return response;
}

void LoginPortal_Endpoints::issueTransientAuthTokenResponse(const RequestContext &request, Mantids30::Protocol::HTTP::APIReturn &response, const std::shared_ptr<TransientAuthenticationContext> &authContext,
                                                            const std::vector<AuthenticationSchemeUsedSlot> &requiredAuthSlots, bool mustChangeCredential, bool canSkipPasswordChange)
{
    // Retrieve configuration parameters from global settings.
    IdentityManager *identityManager = Globals::getIdentityManager();
    uint32_t loginAuthenticationTimeout = Globals::pConfig.get<uint32_t>("LoginPortal.AuthenticationTimeout", 300);
    boost::json::value &jResponse = *response.responseJSON();
    boost::json::object &jResponseObj = jResponse.as_object();

    // A verified factor can authorize its own replacement without granting a session.
    if (mustChangeCredential && !canSkipPasswordChange && authContext->currentSlotId.has_value())
    {
        authContext->mustChangeSlots.insert(authContext->currentSlotId.value());
        LOG_APP->log2(__func__, authContext->accountUUID, request.clientRequest->networkClientInfo.REMOTE_ADDR, Logs::LogLevel::INFO,
                      "Login requires a credential change for slot %u before a session can be issued.", authContext->currentSlotId.value());
    }

    std::optional<uint32_t> nextSlotId = std::nullopt;
    if (!requiredAuthSlots.empty())
    {
        nextSlotId = requiredAuthSlots.begin()->slotId;
    }

    jResponseObj["canSkipPasswordChange"] = canSkipPasswordChange;
    jResponseObj["mustChangeCredential"] = mustChangeCredential;
    jResponseObj["transientToken"] = authContext->issueSignedTransientTokenFromValues(loginAuthenticationTimeout, nextSlotId, request.jwtSigner);

    if (requiredAuthSlots.empty())
    {
        if (authContext->mustChangeSlots.empty())
        {
            TokensManager::issueLPTokenCookie(response, request, authContext);
        }
        else
        {
            // Do not leave an older SSO cookie usable while a change is pending.
            response.cookiesMap["LPToken"].deleteCookie();
            LOG_APP->log2(__func__, authContext->accountUUID, request.clientRequest->networkClientInfo.REMOTE_ADDR, Logs::LogLevel::INFO,
                          "SSO session withheld: mandatory credential changes remain pending.");
        }
        jResponseObj["nextSlot"] = boost::json::value{}; // No new slots to be tested.
    }
    else
    {
        // We can give the credential public data for the next credential:
        Credential credentialPublicData = identityManager->authController->getAccountCredentialPublicData(authContext->accountUUID, nextSlotId.value());

        boost::json::object nextSlot{
            {"slotId",  nextSlotId.value()},
            {"details", credentialPublicData.slotDetails.toJSON()},
        };

        jResponseObj["nextSlot"] = nextSlot;
        jResponseObj["publicData"] = credentialPublicData.toJSON(identityManager->authController->getGlobalAuthenticationPolicy());
        jResponseObj["publicData"].as_object().erase("slotDetails");
    }
}

// Validate credential:
APIReturn LoginPortal_Endpoints::authorize(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    // Get the identity manager from global settings to handle authentication.
    IdentityManager *identityManager = Globals::getIdentityManager();
    std::shared_ptr<TransientAuthenticationContext> authContext = std::make_shared<TransientAuthenticationContext>();

    // Decode the bearer transient token... (and get the Account Name)
    // If the token does not exist, it will get the data from the USER INPUT JSON
    if (!authContext->validateAndMerge_TransientAuthTokenIfExist(request.clientRequest->getAuthorizationBearer(), request.inputJSON, request.jwtValidator))
    {
        LOG_APP->log2(__func__, "", clientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT,
                      "Authorization rejected: transient token validation failed.");
        return {HTTP::Status::Code::S_403_FORBIDDEN,
                "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::UNAUTHENTICATED)),
                authResultToString(AuthenticationResult::UNAUTHENTICATED)};
    }

    if (!identityManager->accounts->isValidLoginIdentifier(authContext->accountName))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_login_identifier", "Enter a valid username or login identifier."};
    }

    if (authContext->currentSlotId == std::nullopt)
    {
        LOG_APP->log2(__func__, authContext->accountUUID, clientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT,
                      "Authorization rejected: the authentication flow has no pending factor.");
        // You don´t need to authorize anything else! it's already authenticated.
        // code warning: this nullopt check prevent usage of .value() after.
        return {HTTP::Status::Code::S_401_UNAUTHORIZED,
                "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::AUTHENTICATION_FAILED)),
                authResultToString(AuthenticationResult::AUTHENTICATION_FAILED)};
    }

    std::map<uint32_t, AuthenticationSlotDetails> authSlots = identityManager->authController->listAllAuthenticationSlots();

    const auto selectedSlot = authSlots.find(*authContext->currentSlotId);
    if (selectedSlot != authSlots.end() && selectedSlot->second.passwordFunction == HashFunction::PIN &&
        !request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "PIN authentication requires HTTPS."};
    }
    // TODO implement other authentication modes (Eg. CRAM)
    AuthenticationResult authRetCode = identityManager->authController->authenticateCredential(clientDetails,
                                                                                               authContext->accountUUID,
                                                                                               DataFormat::JSON::ASSTRING(*request.inputJSON, "password", ""),
                                                                                               authContext->currentSlotId.value(),
                                                                                               getAuthModeFromString(DataFormat::JSON::ASSTRING(*request.inputJSON, "authMode", "MODE_PLAIN")),
                                                                                               DataFormat::JSON::ASSTRING(*request.inputJSON, "challengeSalt", ""),
                                                                                               authContext);

    LOG_APP->log2(__func__,
                  authContext->accountUUID,
                  clientDetails.ipAddress,
                  !IS_CREDENTIAL_AUTHENTICATED(authRetCode) ? Logs::LogLevel::SECURITY_ALERT : Logs::LogLevel::INFO,
                  "Account Authorization Result: %" PRIu32 " - %s, scheme '%" PRIu32 "' and slotId = %'" PRIu32 "'",
                  authRetCode,
                  authResultToString(authRetCode),
                  authContext->schemeId,
                  authContext->currentSlotId.value());

    if (IS_CREDENTIAL_AUTHENTICATED(authRetCode))
    {
        std::vector<AuthenticationSchemeUsedSlot> requiredAuthSlots;

        if (!authContext->validateAndMerge_LPTokenIfExist(request.clientRequest->getCookie("LPToken"), response, request.jwtValidator))
        {
            // Invalid LPToken. (Relogin)
            return response;
        }

        requiredAuthSlots = calculateRequiredAuthSlotsLeftForTheNewTransientAuthToken(authContext, &response);

        if (requiredAuthSlots.empty())
        {
            LOG_APP->log2(__func__, authContext->accountUUID, clientDetails.ipAddress, Logs::LogLevel::ERR,
                          "Authorization cannot advance: scheme %u has no required factor left for verified slot %u.",
                          authContext->schemeId, authContext->currentSlotId.value());
            // Why...? at least should exist 1 left.
            return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR,
                    "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::INTERNAL_ERROR)),
                    authResultToString(AuthenticationResult::INTERNAL_ERROR)};
        }

        // The current slot should be the first to avoid order change (eg. trying to try the OTP before the pass)...
        if (requiredAuthSlots.begin()->slotId != authContext->currentSlotId.value())
        {
            LOG_APP->log2(__func__, authContext->accountUUID, clientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT,
                          "Authorization rejected for scheme %u: verified slot %u does not match the next required slot %u.",
                          authContext->schemeId, authContext->currentSlotId.value(), requiredAuthSlots.begin()->slotId);
            return {HTTP::Status::Code::S_400_BAD_REQUEST,
                    "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::BAD_PARAMETERS)),
                    authResultToString(AuthenticationResult::BAD_PARAMETERS)};
        }

        // Remove the first element from requiredAuthSlots (which is the authenticated credential)
        requiredAuthSlots.erase(requiredAuthSlots.begin());

        authContext->authenticatedSlots.insert(authContext->currentSlotId.value());

        issueTransientAuthTokenResponse(request,
                                        response,
                                        authContext,
                                        requiredAuthSlots,
                                        authRetCode == AuthenticationResult::MUST_CHANGE_CREDENTIAL || authRetCode == AuthenticationResult::EXPIRED_CREDENTIAL,
                                        authRetCode == AuthenticationResult::EXPIRED_CREDENTIAL && authSlots[authContext->currentSlotId.value()].canSkipWhenExpired);
    }
    else
    {
        // Use the same auth... don't go to the next.
        (*response.responseJSON()).as_object()["nextSlot"] = authContext->currentSlotId.value();

        // Prevent account enumeration:

        if (authRetCode == AuthenticationResult::INVALID_ACCOUNT)
        {
            authRetCode = AuthenticationResult::AUTHENTICATION_FAILED;
        }
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(authRetCode)), authResultToString(authRetCode)};
    }

    LOG_APP->log2(__func__,
                  authContext->accountUUID,
                  clientDetails.ipAddress,
                  response.getHTTPResponseCode() != HTTP::Status::Code::S_200_OK ? Logs::LogLevel::SECURITY_ALERT : Logs::LogLevel::INFO,
                  "R/%03" PRIu16 ": %s",
                  static_cast<uint16_t>(response.getHTTPResponseCode()),
                  request.clientRequest->getURI().c_str());

    return response;
}
