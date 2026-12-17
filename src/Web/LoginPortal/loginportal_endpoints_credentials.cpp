#include <Mantids30/Protocol/HTTP/api_return.h>
#include <Mantids30/DataFormat/JSON/json_detail.h>
#include "loginportal_endpoints.h"

#include "globals.h"

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;

APIReturn LoginPortal_Endpoints::changeCredential(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    // Get the identity manager from global settings to handle authentication.
    IdentityManager *identityManager = Globals::getIdentityManager();

    // INPUTS:
    uint32_t slotId = DataFormat::JSON::ASUINT(*request.inputJSON, "slotId", 0);
    Credential newCredential = Credential::createFromJSON( DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON,"newCredential") );
    if (newCredential.hash.empty() && newCredential.pendingPIN.empty())
    {
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::WARNING,
                      "Credential change rejected for slot %u: new credential is missing or empty.", slotId);
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "A new credential is required."};
    }
    if (!newCredential.pendingPIN.empty() && !request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "PIN changes require HTTPS."};
    }
    newCredential.mustChange = false;

    // Set the expiration timestamp automatically on authController->changeAccountCredential
    newCredential.setExpirationTimeAutomatically();

    // LOCAL CONTEXT:
    std::shared_ptr<TransientAuthenticationContext> authContext = std::make_shared<TransientAuthenticationContext>();
    std::string transientAuthTokenStr = request.clientRequest->getAuthorizationBearer();
    //  boost::json::value *jResponse = response.responseJSON();

    // Decode the bearer transient token... (and get the Account Name)
    if (transientAuthTokenStr.empty() || transientAuthTokenStr == "null" ||
        !authContext->validateAndMerge_TransientAuthTokenIfExist(transientAuthTokenStr, request.inputJSON, request.jwtValidator))
    {
        LOG_APP->log2(__func__, "", authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT,
                      "Credential change rejected for slot %u: a valid transient token is required.", slotId);
        return {HTTP::Status::Code::S_403_FORBIDDEN, "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::UNAUTHENTICATED)),
                authResultToString(AuthenticationResult::UNAUTHENTICATED)};
    }

    if (authContext->authenticatedSlots.find(slotId) == authContext->authenticatedSlots.end())
    {
        LOG_APP->log2(__func__, authContext->accountUUID, authClientDetails.ipAddress, Logs::LogLevel::SECURITY_ALERT,
                      "Credential change rejected: slot %u has not been authenticated.", slotId);
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(AuthenticationResult::AUTHENTICATION_FAILED)),
                authResultToString(AuthenticationResult::AUTHENTICATION_FAILED)};
    }

    if (!identityManager->authController->changeAccountCredential(authClientDetails, authContext->accountUUID, authContext->accountUUID, newCredential, slotId))
    {
        LOG_APP->log2(__func__, authContext->accountUUID, authClientDetails.ipAddress, Logs::LogLevel::ERR,
                      "Failed to save the credential change for slot %u.", slotId);
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Internal Error: Failed to change the credential."};
    }

    // Continue from signed authentication state only after the replacement was saved.
    authContext->mustChangeSlots.erase(slotId);
    APIReturn response;
    const auto remainingSlots = calculateRequiredAuthSlotsLeftForTheNewTransientAuthToken(authContext, &response);
    issueTransientAuthTokenResponse(request, response, authContext, remainingSlots, false, false);
    return response;
}
