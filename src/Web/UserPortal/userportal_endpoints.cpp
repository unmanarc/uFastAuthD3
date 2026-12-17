#include "userportal_endpoints.h"
#include "IdentityManager/ds_authentication.h"
#include "globals.h"

#include <algorithm>
#include <tuple>
#include <array>
#include <boost/algorithm/string/join.hpp>
#include <cinttypes>
#include <ctime>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Core/Helpers/totp.h>
#include <boost/regex.hpp>
#include <boost/json/value_to.hpp>

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Runtime;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::Protocol;
using namespace Mantids30::DataFormat;

void UserPortal_Endpoints::addEndpoints(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    addEndpoints_ProfileImages(endpoints);

    // TODO: assign permissions.
    // TODO: log password change/delete
    endpoints->addEndpoint(HTTP::Method::_GET, "getLastLogin", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &getLastLogin);
    endpoints->addEndpoint(HTTP::Method::_GET, "getDashboardData", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &getDashboardData);
    endpoints->addEndpoint(HTTP::Method::_GET, "searchAccountSessions", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &searchAccountSessions);
    endpoints->addEndpoint(HTTP::Method::_GET, "searchAccountCredentialsActivity", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &searchAccountCredentialsActivity);
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountDetailFieldsValues", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &getAccountDetailFieldsValues);
    endpoints->addEndpoint(HTTP::Method::_PUT, "updateAccountDetailFieldsValues", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &updateAccountDetailFieldsValues);
    endpoints->addEndpoint(HTTP::Method::_GET, "listAccountApplicationsFullInfo", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &listAccountApplicationsFullInfo);
    endpoints->addEndpoint(HTTP::Method::_GET, "listAllAuthCredentialSlotsPublicData", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &listAllAuthCredentialSlotsPublicData);
    endpoints->addEndpoint(HTTP::Method::_POST, "activateCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &activateCredential);
    endpoints->addEndpoint(HTTP::Method::_POST, "activateOTPCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &activateOTP);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &removeCredential);
    endpoints->addEndpoint(HTTP::Method::_POST, "createChallengeToken", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &createChallengeToken);
    endpoints->addEndpoint(HTTP::Method::_POST, "changeCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &changeCredential);
    endpoints->addEndpoint(HTTP::Method::_PUT, "setDuressCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &setDuressCredential);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeDuressCredential", SecurityRequirements::JWT_COOKIE_AUTH, {}, nullptr, &removeDuressCredential);
}

bool UserPortal_Endpoints::validateCredentialChallenge(const RequestContext &request, std::string_view operation, JWT::Token &challenge, APIReturn &response)
{
    const std::string signedToken = request.clientRequest->getCookie("ChallengeToken");
    if (!request.jwtValidator->verify(signedToken, &challenge) || challenge.getClaim("type") != "challenge" ||
        challenge.getSubject() != request.jwtToken->getSubject() || challenge.getClaim("app") != request.jwtToken->getClaim("app") ||
        DataFormat::JSON::ASSTRING_D(challenge.getClaim("parentTokenId"), "") != request.jwtToken->getJwtId() ||
        DataFormat::JSON::ASSTRING(challenge.getClaim("details"), "operation", "") != operation)
    {
        response = APIReturn{HTTP::Status::Code::S_401_UNAUTHORIZED, "credential_verification_required", "Verify the current credential and try again."};
        return false;
    }
    // A late response or another tab may overwrite the shared challenge cookie.
    const auto requestedSlot = boost::json::try_value_to<uint32_t>(DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "slotId"));
    const auto signedSlot = DataFormat::JSON::ASUINT_D(challenge.getClaim("slotId"), 0);
    const auto binding = Globals::getIdentityManager()->authController->getAccountCredentialBinding(challenge.getSubject(), signedSlot);
    if (!requestedSlot || *requestedSlot != signedSlot || !binding ||
        *binding != DataFormat::JSON::ASSTRING_D(challenge.getClaim("credentialBinding"), ""))
    {
        response = APIReturn{HTTP::Status::Code::S_401_UNAUTHORIZED, "credential_verification_required", "Verify the current credential and try again."};
        return false;
    }
    return true;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::changeCredential(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;
    JWT::Token challengeToken;
    if (!validateCredentialChallenge(request, "changeCredential", challengeToken, response))
    {
        return response;
    }

    std::string_view accountUUID = challengeToken.getSubject();
    uint32_t slotId = DataFormat::JSON::ASUINT_D(challengeToken.getClaim("slotId"), 0);

    Credential cred;
    cred.fromJSON(DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "credential"));
    if (!cred.pendingPIN.empty() && !request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "PIN changes require HTTPS."};
    }
    cred.setExpirationTimeAutomatically();

    const std::string binding(DataFormat::JSON::ASSTRING_D(challengeToken.getClaim("credentialBinding"), ""));
    if (!Globals::getIdentityManager()->authController->changeAccountCredential(clientDetails, accountUUID, accountUUID, cred, slotId, binding))
    {
        if (!validateCredentialChallenge(request, "changeCredential", challengeToken, response))
        {
            return response;
        }
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "change_credential_failed", "Failed to change credential"};
    }

    response.cookiesMap["ChallengeToken"].deleteCookie();
    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::createChallengeToken(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    // Parse input parameters
    if (!DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "slotId") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "verification") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "details"))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "missing_fields", "slotId + verification + details are required"};
    }

    uint32_t slotId = DataFormat::JSON::ASUINT((*request.inputJSON), "slotId", 0);
    const auto slots = Globals::getIdentityManager()->authController->listAllAuthenticationSlots();
    const auto selected = slots.find(slotId);
    const auto operation = DataFormat::JSON::ASSTRING(DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "details"), "operation", "");
    const bool emergencyOperation = operation == "setDuressCredential" || operation == "removeDuressCredential";
    if (!request.clientRequest->networkClientInfo.isSecure &&
        (emergencyOperation || (selected != slots.end() && selected->second.passwordFunction == HashFunction::PIN)))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "Credential verification requires HTTPS."};
    }
    std::string verification (DataFormat::JSON::ASSTRING((*request.inputJSON), "verification", ""));
    std::string credentialBinding;
    AuthenticationResult authResult = Globals::getIdentityManager()->authController->authenticateCredentialForChallenge(clientDetails, accountUUID, verification, slotId, credentialBinding);

    // Log the authentication result
    LOG_APP->log2(__func__,
                  accountUUID,
                  clientDetails.ipAddress,
                  authResult != AuthenticationResult::AUTHENTICATED ? Logs::LogLevel::SECURITY_ALERT : Logs::LogLevel::INFO,
                  "Account Authorization Result: %" PRIu16 " - %s, for application '%s', and slotId = '%" PRIu32 "'",
                  static_cast<uint16_t>(authResult),
                  authResultToString(authResult),
                  std::string(DataFormat::JSON::ASSTRING_D(request.jwtToken->getClaim("app"))).c_str(),
                  slotId);

    if (!IS_CREDENTIAL_AUTHENTICATED(authResult))
    {
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(authResult)), authResultToString(authResult)};
    }

    JWT::Token token;
    token.setExpirationTime(time(nullptr) + 120); // 2 min token.
    token.setSubject(std::string(request.jwtToken->getSubject()));
    token.setClaim("type", "challenge");
    token.setClaim("app", request.jwtToken->getClaim("app"));
    token.setClaim("parentTokenId", request.jwtToken->getJwtId());
    token.setClaim("slotId", slotId);
    token.setClaim("credentialBinding", credentialBinding);
    token.setClaim("details", DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "details"));

    HTTP::Headers::Cookie cookie = HTTP::Headers::Cookie();
    cookie.value = request.jwtSigner->signFromToken(token, false);
    cookie.expires = HTTP::Date(token.getExpirationTime());
    response.cookiesMap["ChallengeToken"] = cookie;
    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::listAllAuthCredentialSlotsPublicData(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    boost::json::array result{};
    std::string_view accountUUID = request.jwtToken->getSubject();
    std::map<uint32_t, std::pair<bool, Credential>> creds = Globals::getIdentityManager()->authController->listAllAuthCredentialSlotsPublicDataForAccount(accountUUID);
    const AuthenticationPolicy &authPolicy = Globals::getIdentityManager()->authController->getGlobalAuthenticationPolicy();

    for (const auto &credEntry : creds)
    {
        const auto duress = credEntry.second.first
            ? Globals::getIdentityManager()->authController->hasAccountDuressCredential(accountUUID, credEntry.first)
            : std::optional<bool>(false);
        if (!duress)
        {
            return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "credential_lookup_failed", "Unable to load credentials."};
        }
        boost::json::object entry{
            {"hasDuressCredential", *duress},
            {"slotId",     credEntry.first},
            {"isActive",   credEntry.second.first},
            {"credential", credEntry.second.second.toJSON(authPolicy)},
        };
        result.push_back(entry);
    }

    return boost::json::value(result);
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::listAccountApplicationsFullInfo(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    boost::json::array result{};
    std::string_view accountUUID = request.jwtToken->getSubject();

    for (const AccountApplicationInfo &appInfo : Globals::getIdentityManager()->applications->listAccountApplicationsFullInfo(accountUUID))
    {
        result.push_back(appInfo.toJSON());
    }

    return boost::json::value(result);
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::updateAccountDetailFieldsValues(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    // Get the list of field values from input
    boost::json::value fieldValuesArray = DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON,"fieldValues");

    if (!fieldValuesArray.is_array())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field values must be an array"};
    }

    std::map<std::string, std::string> fieldValues;

    // Process each field value in the array
    for (const auto &i : fieldValuesArray.as_array())
    {
        const auto &value = DataFormat::JSON::MEMBER_OR_NULL(i, "value");
        if (!value.is_null() && !value.is_string())
        {
            return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field values must be strings or null"};
        }
        std::string fieldName (DataFormat::JSON::ASSTRING(i, "name", ""));
        std::string fieldValue (DataFormat::JSON::ASSTRING(i, "value", ""));
        if (!fieldName.empty())
        {
            fieldValues[fieldName] = fieldValue;
        }
    }

    // Update account detail fields values
    UpdateAccountDetailFieldValuesResult result = Globals::getIdentityManager()->accounts->updateAccountDetailFieldValues(clientDetails, accountUUID, accountUUID, fieldValues, false);

    switch (result.status)
    {
    case UpdateAccountDetailFieldValuesResult::Status::SUCCESS:
        return response;

    case UpdateAccountDetailFieldValuesResult::Status::INVALID_FIELD:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_field", "One or more field names do not exist: " + boost::algorithm::join(result.duplicateFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::PERMISSION_DENIED:
        return {HTTP::Status::Code::S_403_FORBIDDEN, "permission_denied", "User lacks permission to edit one or more fields"};

    case UpdateAccountDetailFieldValuesResult::Status::REGEX_VALIDATION_FAILED:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "regex_validation_failed", "One or more values failed regex validation: " + boost::algorithm::join(result.regexInvalidFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_image", "Invalid image. Use a static JPEG, PNG or GIF within the field's file size and dimension limits."};

    case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_LOGIN_IDENTIFIER:
        return {HTTP::Status::Code::S_409_CONFLICT, "duplicate_login_identifier", "Login identifier conflict for fields: " + boost::algorithm::join(result.duplicateFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_UNIQUE_FIELD:
        return {HTTP::Status::Code::S_409_CONFLICT, "duplicate_unique_field", "Unique field conflict for fields: " + boost::algorithm::join(result.uniqueInvalidFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::DB_ERROR:
    default:
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Database error while updating account detail fields values"};
    }
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::getAccountDetailFieldsValues(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    std::map<std::string, AccountDetailFieldValue> fieldValues = Globals::getIdentityManager()->accounts->getAccountDetailFieldValues(accountUUID);

    std::vector<std::pair<std::string, AccountDetailFieldValue>> sortedFieldValues(fieldValues.begin(), fieldValues.end());
    std::sort(sortedFieldValues.begin(),
              sortedFieldValues.end(),
              [](const std::pair<std::string, AccountDetailFieldValue> &a, const std::pair<std::string, AccountDetailFieldValue> &b) { return std::make_tuple(a.second.groupName.empty(), a.second.groupOrderPriority, a.second.groupName, a.second.orderPriority, a.first)
                  < std::make_tuple(b.second.groupName.empty(), b.second.groupOrderPriority, b.second.groupName, b.second.orderPriority, b.first); });

    boost::json::array result{};
    for (const auto &fieldValue : sortedFieldValues)
    {
        result.push_back(fieldValue.second.toJSON());
    }

    return boost::json::value(result);
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::searchAccountCredentialsActivity(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    std::string_view accountUUID = request.jwtToken->getSubject();
    return Globals::getIdentityManager()->authController->searchAccountCredentialsActivity(accountUUID, *request.inputJSON);
}

/** @brief Validate the requested status before searching the authenticated account's sessions. */
UserPortal_Endpoints::APIReturn UserPortal_Endpoints::searchAccountSessions(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    static constexpr std::array<std::string_view, 6> statuses{"all", "open", "active", "idle", "closed", "expired"};
    const auto &status = DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "sessionStatus");
    if (DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "sessionStatus")
        && (!status.is_string() || std::find(statuses.begin(), statuses.end(), DataFormat::JSON::ASSTRING_D(status, "")) == statuses.end()))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_session_status", "Unknown session status filter"};
    }
    std::string_view accountUUID = request.jwtToken->getSubject();
    return Globals::getIdentityManager()->authController->searchAccountSessions(accountUUID, *request.inputJSON);
}

/** @brief Return the authenticated account's last login and recorded source information. */
boost::json::value getLastLoginJSON(const RequestContext &request)
{
    std::string_view accountUUID = request.jwtToken->getSubject();
    IdentityManager::LastAccountAccessResult lastLoginOpt = Globals::getIdentityManager()->authController->getAccountLastAccess(accountUUID);

    boost::json::value timestampValue = lastLoginOpt.lastAccess ? boost::json::value(static_cast<int64_t>(lastLoginOpt.lastAccess.value().time)) : boost::json::value{};
    boost::json::value appNameValue = lastLoginOpt.lastAccess ? boost::json::value(lastLoginOpt.lastAccess.value().app) : boost::json::value{};

    return boost::json::object{
        {"timestamp", timestampValue},
        {"appName",   appNameValue},
        {"loginIP", lastLoginOpt.lastAccess ? boost::json::value(lastLoginOpt.lastAccess->ipAddress) : boost::json::value{}},
        {"loginUserAgent", lastLoginOpt.lastAccess ? boost::json::value(lastLoginOpt.lastAccess->userAgent) : boost::json::value{}},
    };
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::getDashboardData(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    std::string_view accountUUID = request.jwtToken->getSubject();
    uint32_t activeSessionsCount = Globals::getIdentityManager()->authController->getAccountActiveSessionsCount(accountUUID);
    std::pair<uint32_t, uint32_t> activePasswordSlots = Globals::getIdentityManager()->authController->getAccountActiveCredentialsCount(accountUUID);
    std::set<std::string> applications = Globals::getIdentityManager()->applications->listAccountApplications(accountUUID);

    return boost::json::object{
        {"lastLogin",           getLastLoginJSON(request)},
        {"activeSessionsCount", activeSessionsCount},
        {"activePasswordSlots", boost::json::object{
            {"used",  activePasswordSlots.second},
            {"total", activePasswordSlots.first},
        }},
        {"applicationsCount",   applications.size()},
    };
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::getLastLogin(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    return getLastLoginJSON(request);
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::activateCredential(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    // Parse input parameters
    if (!DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "slotId") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "hash") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "ssalt"))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "missing_fields", "slotId, hash, and ssalt are required"};
    }

    uint32_t slotId = DataFormat::JSON::ASUINT((*request.inputJSON), "slotId", 0);
    std::string hash (DataFormat::JSON::ASSTRING((*request.inputJSON), "hash", ""));
    std::string ssalt (DataFormat::JSON::ASSTRING((*request.inputJSON), "ssalt", ""));

    const auto slots = Globals::getIdentityManager()->authController->listAllAuthenticationSlots();
    const auto selected = slots.find(slotId);
    if (selected != slots.end() && selected->second.passwordFunction == HashFunction::PIN && !request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "PIN activation requires HTTPS."};
    }
    // Check if credential already exists using the new function
    if (Globals::getIdentityManager()->authController->doesCredentialSlotExistOnAccount(accountUUID, slotId))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "activation_failed", "Credential is already activated"};
    }

    if (!Globals::getIdentityManager()->authController->activateAccountCredential(clientDetails, accountUUID, accountUUID, slotId, hash, ssalt))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "activation_failed", "Failed to activate credential"};
    }

    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::activateOTP(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    if (!DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "slotId") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "seed"))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "missing_fields", "slotId and seed are required"};
    }

    uint32_t slotId = DataFormat::JSON::ASUINT((*request.inputJSON), "slotId", 0);
    std::string seed (DataFormat::JSON::ASSTRING((*request.inputJSON), "seed", ""));

    if (Globals::getIdentityManager()->authController->doesCredentialSlotExistOnAccount(accountUUID, slotId))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "activation_failed", "OTP credential is already activated"};
    }

    if (!Globals::getIdentityManager()->authController->activateAccountCredential(clientDetails, accountUUID, accountUUID, slotId, seed, ""))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "activation_failed", "Failed to activate OTP credential"};
    }

    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::removeCredential(void *context, const RequestContext &request, ClientDetails &clientDetails)
{
    APIReturn response;

    std::string_view accountUUID = request.jwtToken->getSubject();

    // Parse input parameters
    if (!DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "slotId") || !DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "verification"))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "missing_fields", "slotId and verification is required"};
    }

    uint32_t slotId = DataFormat::JSON::ASUINT((*request.inputJSON), "slotId", 0);
    const auto slots = Globals::getIdentityManager()->authController->listAllAuthenticationSlots();
    const auto selected = slots.find(slotId);
    if (selected != slots.end() && selected->second.passwordFunction == HashFunction::PIN && !request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "PIN verification requires HTTPS."};
    }
    std::string verification (DataFormat::JSON::ASSTRING((*request.inputJSON), "verification", ""));

    AuthenticationResult authResult = Globals::getIdentityManager()->authController->authenticateCredential(clientDetails, accountUUID, verification, slotId);

    // Log the authentication result
    LOG_APP->log2(__func__,
                  accountUUID,
                  clientDetails.ipAddress,
                  authResult != AuthenticationResult::AUTHENTICATED ? Logs::LogLevel::SECURITY_ALERT : Logs::LogLevel::INFO,
                  "Account Authorization Result: %" PRIu16 " - %s, for application '%s', and slotId = '%" PRIu32 "'",
                  static_cast<uint16_t>(authResult),
                  authResultToString(authResult),
                  std::string(DataFormat::JSON::ASSTRING_D(request.jwtToken->getClaim("app"))).c_str(),
                  slotId);

    if (!IS_CREDENTIAL_AUTHENTICATED(authResult))
    {
        return {HTTP::Status::Code::S_401_UNAUTHORIZED, "AUTH_ERR_" + std::to_string(static_cast<uint16_t>(authResult)), authResultToString(authResult)};
    }

    if (!Globals::getIdentityManager()->authController->removeAccountCredential(clientDetails, accountUUID, accountUUID, slotId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "deletion_failed", "Failed to delete credential"};
    }

    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::setDuressCredential(void *, const RequestContext &request, ClientDetails &client)
{
    APIReturn response;
    if (!request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "Emergency protection requires HTTPS."};
    }
    JWT::Token challenge;
    if (!validateCredentialChallenge(request, "setDuressCredential", challenge, response))
    {
        return response;
    }
    const auto slot = DataFormat::JSON::ASUINT_D(challenge.getClaim("slotId"), 0);
    auto *controller = Globals::getIdentityManager()->authController;
    const auto primary = controller->getAccountCredentialPublicData(challenge.getSubject(), slot);
    const std::string secret(DataFormat::JSON::ASSTRING(*request.inputJSON, "secret", ""));
    if (primary.slotDetails.passwordFunction == HashFunction::GAUTHTIME)
    {
        const std::string code(DataFormat::JSON::ASSTRING(*request.inputJSON, "code", ""));
        if (!CredentialValidator::isValidTOTPSecret(secret) || !boost::regex_match(code, boost::regex("[0-9]{6}")) ||
            !Core::Helpers::OTP::TOTP::verifyToken(secret, code))
        {
            return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_otp", "Verify the new emergency authenticator code."};
        }
    }
    const std::string binding(DataFormat::JSON::ASSTRING_D(challenge.getClaim("credentialBinding"), ""));
    if (!controller->setAccountDuressCredential(client, challenge.getSubject(), slot, secret, binding))
    {
        if (!validateCredentialChallenge(request, "setDuressCredential", challenge, response))
        {
            return response;
        }
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_credential", "Use a different credential that meets this slot's requirements."};
    }
    response.cookiesMap["ChallengeToken"].deleteCookie();
    return response;
}

UserPortal_Endpoints::APIReturn UserPortal_Endpoints::removeDuressCredential(void *, const RequestContext &request, ClientDetails &client)
{
    APIReturn response;
    if (!request.clientRequest->networkClientInfo.isSecure)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "https_required", "Emergency protection requires HTTPS."};
    }
    JWT::Token challenge;
    if (!validateCredentialChallenge(request, "removeDuressCredential", challenge, response))
    {
        return response;
    }
    const auto slot = DataFormat::JSON::ASUINT_D(challenge.getClaim("slotId"), 0);
    const std::string binding(DataFormat::JSON::ASSTRING_D(challenge.getClaim("credentialBinding"), ""));
    if (!Globals::getIdentityManager()->authController->removeAccountDuressCredential(client, challenge.getSubject(), slot, binding))
    {
        if (!validateCredentialChallenge(request, "removeDuressCredential", challenge, response))
        {
            return response;
        }
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "credential_update_failed", "Unable to update emergency protection."};
    }
    response.cookiesMap["ChallengeToken"].deleteCookie();
    return response;
}
