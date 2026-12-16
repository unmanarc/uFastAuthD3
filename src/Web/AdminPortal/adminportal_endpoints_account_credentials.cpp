#include "adminportal_endpoints_account_credentials.h"

#include "globals.h"
#include <Mantids30/Runtime/Logs/applog.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <utility>

using namespace Mantids30::Runtime;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30;
using namespace Mantids30::Protocol;

void AdminPortal_Endpoints_AccountCredentials::addEndpoints_AccountCredentials(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    // Account Credential Slots:
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountCredentialSlots", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &getAccountCredentialSlots);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeAccountCredentialSlot", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &removeAccountCredentialSlot);
    endpoints->addEndpoint(HTTP::Method::_PUT, "setAccountCredentialLockedStatus", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &setAccountCredentialLockedStatus);
    endpoints->addEndpoint(HTTP::Method::_PUT, "setMustChangeCredential", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &setMustChangeCredential);
    endpoints->addEndpoint(HTTP::Method::_POST, "generateMasterPassword", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &generateMasterPassword);
}

APIReturn AdminPortal_Endpoints_AccountCredentials::getAccountCredentialSlots(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    // Get credential slots for the account
    std::map<uint32_t, AuthenticationSlotDetails> allSlots = Globals::getIdentityManager()->authController->listAllAuthenticationSlots();

    // Get account credential data
    std::map<uint32_t, Credential> accountCredentialsPublicData = Globals::getIdentityManager()->authController->getAccountAllCredentialsPublicData(accountUUID);

    boost::json::object jResponse{
        {"slots",             boost::json::array{}},
        {"currentAuthPolicy", boost::json::value{}},
    };

    for (const auto &slot : allSlots)
    {
        boost::json::object rSlot{
            {"slotId",   slot.first},
            {"slotInfo", slot.second.toJSON()},
            {"slotData", boost::json::value{}},
        };
        if (auto it = accountCredentialsPublicData.find(slot.first); it != accountCredentialsPublicData.end())
        {
            Credential slotData = it->second;
            rSlot["slotData"] = slotData.toJSON(slotData.currentAuthPolicy);
            jResponse["currentAuthPolicy"] = slotData.currentAuthPolicy.toJSON();
        }

        DataFormat::JSON::ARRAY_APPEND(jResponse["slots"].as_array(), rSlot);
    }

    return jResponse;
}

APIReturn AdminPortal_Endpoints_AccountCredentials::removeAccountCredentialSlot(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    uint32_t slotId = DataFormat::JSON::ASUINT(*request.inputJSON, "slotId", 0);

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (slotId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Slot ID is required"};
    }

    if (slotId == 1)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Can´t remove the credential slot 1 (Master Password)"};
    }

    // Delete the credential slot for the account
    if (!Globals::getIdentityManager()->authController->removeAccountCredential(authClientDetails,request.jwtToken->getSubject(), accountUUID, slotId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to delete the credential slot"};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_AccountCredentials::setAccountCredentialLockedStatus(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    uint32_t slotId = DataFormat::JSON::ASUINT(*request.inputJSON, "slotId", 0);
    bool lockedStatus = DataFormat::JSON::ASBOOL(*request.inputJSON, "lockedStatus", false);

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (slotId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Slot ID is required"};
    }

    // Block the credential slot for the account
    if (!Globals::getIdentityManager()->authController->setAccountCredentialLockedStatus(authClientDetails,request.jwtToken->getSubject(), accountUUID, slotId, lockedStatus))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to set the lock state on the credential slot"};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_AccountCredentials::setMustChangeCredential(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    uint32_t slotId = DataFormat::JSON::ASUINT(*request.inputJSON, "slotId", 0);
    bool mustChange = DataFormat::JSON::ASBOOL(*request.inputJSON, "mustChange", true);

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (slotId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Slot ID is required"};
    }

    // Force credential expiration for the account slot
    if (!Globals::getIdentityManager()->authController->setAccountCredentialMustChange(authClientDetails,request.jwtToken->getSubject(), accountUUID, slotId, mustChange))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to change credential flag to change"};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_AccountCredentials::generateMasterPassword(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    // Generate a new master password for the account
    std::string newTempPassword;
    bool ok = Globals::getIdentityManager()->authController->recoverAccountMasterCredential(authClientDetails,request.jwtToken->getSubject(), accountUUID, &newTempPassword);

    if (!ok)
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to generate new master password"};
    }

    return boost::json::value(boost::json::object{
        {"password", newTempPassword},
    });
}
