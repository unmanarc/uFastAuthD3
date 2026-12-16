#include "adminportal_endpoints_accounts.h"
#include "IdentityManager/accountimage.h"
#include "IdentityManager/ds_account.h"
#include "IdentityManager/ds_application.h"
#include "IdentityManager/ds_authentication.h"
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Runtime/Logs/applog.h>

#include <Mantids30/DataFormat/JSON/json_accessors.h>
#include <Mantids30/DataFormat/JSON/json_accessors_array.h>
#include <Mantids30/DataFormat/JSON/json_detail.h>
#include "defs.h"
#include "globals.h"
#include <Mantids30/DataFormat/JSON/json.h>
#include <algorithm>
#include <tuple>
#include <boost/algorithm/string/join.hpp>
#include <boost/json/array.hpp>
#include <boost/json/object.hpp>
#include <string>

using namespace Mantids30::Runtime;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30;
using namespace Mantids30::Protocol;

void AdminPortal_Endpoints_Accounts::addEndpoints_Accounts(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    // Accounts:
    endpoints->addEndpoint(HTTP::Method::_POST, "createAccount", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &createAccount);
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountDisplayName", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &getAccountDisplayName);
    endpoints->addEndpoint(HTTP::Method::_GET, "searchAccounts", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &searchAccounts);
    endpoints->addEndpoint(HTTP::Method::_POST, "confirmAccount", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &confirmAccount);
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountDetailFieldsValues", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &getAccountDetailFieldsValues);
    endpoints->addEndpoint(HTTP::Method::_PUT, "updateAccountDetailFieldsValues", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &updateAccountDetailFieldsValues);
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountFlags", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &getAccountFlags);
    endpoints->addEndpoint(HTTP::Method::_PATCH, "changeAccountFlags", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &changeAccountFlags);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeAccount", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_DELETE"}, nullptr, &removeAccount);

    // Accounts-Applications:
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountApplications", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_READ"}, nullptr, &getAccountApplications);
    endpoints->addEndpoint(HTTP::Method::_POST, "addAccountToApplication", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &addAccountToApplication);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeAccountFromApplication", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &removeAccountFromApplication);
    // Fields
    endpoints->addEndpoint(HTTP::Method::_GET, "listAccountDetailFieldGroups", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_READ"}, nullptr, &listAccountDetailFieldGroups);
    endpoints->addEndpoint(HTTP::Method::_POST, "createAccountDetailFieldGroup", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &createAccountDetailFieldGroup);
    endpoints->addEndpoint(HTTP::Method::_PUT, "renameAccountDetailFieldGroup", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &renameAccountDetailFieldGroup);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeAccountDetailFieldGroup", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &removeAccountDetailFieldGroup);
    endpoints->addEndpoint(HTTP::Method::_PATCH, "moveAccountDetailFieldGroup", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &moveAccountDetailFieldGroup);
    endpoints->addEndpoint(HTTP::Method::_GET, "listDetailFields", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_READ"}, nullptr, &listDetailFields);
    endpoints->addEndpoint(HTTP::Method::_GET, "searchFields", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_READ"}, nullptr, &searchFields);
    endpoints->addEndpoint(HTTP::Method::_POST, "createAccountDetailField", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &createAccountDetailField);
    endpoints->addEndpoint(HTTP::Method::_PUT, "updateAccountDetailField", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &updateAccountDetailField);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeAccountDetailField", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &removeAccountDetailField);
    endpoints->addEndpoint(HTTP::Method::_GET, "getAccountDetailField", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_READ"}, nullptr, &getAccountDetailField);
    endpoints->addEndpoint(HTTP::Method::_PATCH, "moveAccountDetailFieldUp", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &moveAccountDetailFieldUp);
    endpoints->addEndpoint(HTTP::Method::_PATCH, "moveAccountDetailFieldDown", SecurityRequirements::JWT_COOKIE_AUTH, {"CONFIG_WRITE"}, nullptr, &moveAccountDetailFieldDown);

    endpoints->addEndpoint(HTTP::Method::_POST, "extendAccountInactivity", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &extendInactivity);
}

AdminPortal_Endpoints_Accounts::APIReturn AdminPortal_Endpoints_Accounts::extendInactivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    time_t validUntil = DataFormat::JSON::ASINT64(*request.inputJSON, "validUntil", 0);

    // Validate that account name is not empty
    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account Name is Empty"};
    }

    if (!Globals::getIdentityManager()->accounts->extendInactivity(accountUUID, validUntil))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed extend inactivity"};
    }

    LOG_APP->log2(__func__, request.jwtToken->getSubject(), authClientDetails.ipAddress, Logs::LogLevel::INFO,
                  "Inactivity extension saved for account '%s', validUntil=%lld.", accountUUID.c_str(), static_cast<long long>(validUntil));
    return {};
}

APIReturn AdminPortal_Endpoints_Accounts::confirmAccount(void *, const RequestContext &request, ClientDetails &client)
{
    const std::string account(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    auto *identity = Globals::getIdentityManager();
    if (account.empty() || !identity->accounts->doesAccountExist(account))
    {
        return {Status::Code::S_404_NOT_FOUND, "not_found", "Account does not exist."};
    }
    if (identity->accounts->getAccountFlags(account).confirmed)
    {
        return {};
    }
    const auto token = identity->authController->getAccountConfirmationToken(account);
    if (token.empty() || !identity->accounts->confirmAccount(client, request.jwtToken->getSubject(), account, token))
    {
        return {Status::Code::S_500_INTERNAL_SERVER_ERROR, "confirmation_failed", "The account could not be confirmed."};
    }
    return {};
}

/** @brief Create an administrator-managed account only after all mandatory details are supplied. */
APIReturn AdminPortal_Endpoints_Accounts::createAccount(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    // Extract account name from request

    // Initialize account flags from request
    AccountFlags accountFlags;
    accountFlags.fromJSON(DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "flags"));

    // Can't create admin from non-admin account:
    if (accountFlags.admin && !request.jwtToken->isAdmin())
    {
        accountFlags.admin = false;
    }

    // Parse application definitions from request
    std::map<std::string, ApplicationDef> applicationDefs;
    for (const auto &app : DataFormat::JSON::ASARRAY_OR_EMPTY(*request.inputJSON, "applications"))
    {
        ApplicationDef appDef;
        std::string appName(DataFormat::JSON::ASSTRING(app, "name", ""));
        appDef.isAppAdmin = DataFormat::JSON::ASBOOL(app, "isAppAdmin", false);

        // Can't create application admin without APP_MODIFY scope.
        if (appDef.isAppAdmin && !request.jwtToken->hasScope("APP_MODIFY"))
        {
            appDef.isAppAdmin = false;
        }

        // Parse roles
        for (const auto &role : DataFormat::JSON::ASARRAY_OR_EMPTY(app, "roles"))
        {
            appDef.roles.insert(std::string(DataFormat::JSON::ASSTRING_D(role, "")));
        }

        // Parse scopes
        for (const auto &scope : DataFormat::JSON::ASARRAY_OR_EMPTY(app, "scopes"))
        {
            appDef.scopes.insert(std::string(DataFormat::JSON::ASSTRING_D(scope, "")));
        }

        if (!applicationDefs.count(appName))
        {
            applicationDefs[appName] = appDef;
        }
    }

    // Add default applications (Login Portal and User Portal) if not already provided in input
    if (!applicationDefs.count(IAM_LOGINPORTAL_APPNAME))
    {
        applicationDefs[IAM_LOGINPORTAL_APPNAME] = {accountFlags.admin};
    }
    if (!applicationDefs.count(IAM_USRPORTAL_APPNAME))
    {
        applicationDefs[IAM_USRPORTAL_APPNAME] = {accountFlags.admin, {"GENERIC_USER"}};
    }
    if (accountFlags.admin && !applicationDefs.count(IAM_ADMPORTAL_APPNAME))
    {
        applicationDefs[IAM_ADMPORTAL_APPNAME] = {accountFlags.admin};
    }

    // Parse detail field values from request
    std::map<std::string, std::string> fieldValues;

    for (const auto &fv : DataFormat::JSON::ASARRAY_OR_EMPTY(*request.inputJSON, "fieldValues"))
    {
        std::string fieldName(DataFormat::JSON::ASSTRING(fv, "name", ""));
        std::string fieldValue(DataFormat::JSON::ASSTRING(fv, "value", ""));

        if (!fieldName.empty())
        {
            fieldValues[fieldName] = fieldValue;
        }
    }

    // Validate the current schema before inserting any account or relationship rows.
    const auto fields = Globals::getIdentityManager()->accounts->listAccountDetailFields();
    for (const auto &[name, field] : fields)
    {
        const auto value = fieldValues.find(name);
        if (!field.isOptionalField && (value == fieldValues.end() || value->second.empty()))
        {
            return {HTTP::Status::Code::S_400_BAD_REQUEST, "required_field", "Please complete the required field: " + name};
        }
    }

    // Add the new account to the system with specified expiration and flags
    int64_t expirationDate = DataFormat::JSON::ASINT64(*request.inputJSON, "expirationDate", 0);
    CreateAccountResult createResult = Globals::getIdentityManager()
                                           ->accounts->createAccount(expirationDate, accountFlags, authClientDetails, request.jwtToken->getSubject(), applicationDefs, fieldValues);
    if (!createResult.success)
    {
        // Check if the failure is due to detail field validation
        auto detailStatus = createResult.detailResult.status;
        if (detailStatus != UpdateAccountDetailFieldValuesResult::Status::SUCCESS)
        {
            switch (detailStatus)
            {
            case UpdateAccountDetailFieldValuesResult::Status::INVALID_FIELD:
                return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_field", "One or more field names do not exist: " + boost::algorithm::join(createResult.detailResult.duplicateFields, ", ")};

            case UpdateAccountDetailFieldValuesResult::Status::PERMISSION_DENIED:
                return {HTTP::Status::Code::S_403_FORBIDDEN, "permission_denied", "User lacks permission to edit one or more detail fields"};

            case UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED:
                return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_image", "Invalid image. Use a static JPEG, PNG or GIF within the configured limits."};

            case UpdateAccountDetailFieldValuesResult::Status::REGEX_VALIDATION_FAILED:
                return {HTTP::Status::Code::S_400_BAD_REQUEST,
                        "regex_validation_failed",
                        "One or more field values failed regex validation: " + boost::algorithm::join(createResult.detailResult.regexInvalidFields, ", ")};

            case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_LOGIN_IDENTIFIER:
                return {HTTP::Status::Code::S_409_CONFLICT,
                        "duplicate_login_identifier",
                        "Login identifier conflict for field(s): " + boost::algorithm::join(createResult.detailResult.duplicateFields, ", ")};

            case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_UNIQUE_FIELD:
                return {HTTP::Status::Code::S_409_CONFLICT,
                        "duplicate_unique_field",
                        "Unique field conflict for field(s): " + boost::algorithm::join(createResult.detailResult.uniqueInvalidFields, ", ")};

            case UpdateAccountDetailFieldValuesResult::Status::DB_ERROR:
            default:
                return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Database error while setting account detail field values"};
            }
        }

        // General database/transaction failure (account insert, activation token, application association, roles, scopes, or transaction commit)
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Failed to create the account in the database. The transaction was rolled back."};
    }

    const std::string &accountUUID = createResult.accountUUID;

    // Extract credential information from request
    boost::json::value tempCredential = DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "tempCredential");
    std::string secretTempPass(DataFormat::JSON::ASSTRING(*request.inputJSON, "secretTempPass", ""));

    Credential newCredentialData;
    uint32_t slotId = DataFormat::JSON::ASUINT(*request.inputJSON, "slotId", 1);

    // Either tempCredential or secretTempPass must be provided
    if (tempCredential != boost::json::value{})
    {
        newCredentialData = Credential::createFromJSON(tempCredential);
    }
    else if (!secretTempPass.empty())
    {
        newCredentialData = Credential::createSHA256TemporalCredential(secretTempPass);
    }
    else
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Either tempCredential or secretTempPass must be provided"};
    }

    newCredentialData.setExpirationTimeAutomatically();

    // Apply the credential to the new account
    if (!Globals::getIdentityManager()->authController->changeAccountCredential(authClientDetails, request.jwtToken->getSubject(), accountUUID, newCredentialData, slotId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to change the credential on the new user."};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_Accounts::getAccountFlags(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    return Globals::getIdentityManager()->accounts->getAccountFlags(accountUUID).toJSON();
}

APIReturn AdminPortal_Endpoints_Accounts::changeAccountFlags(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (!DataFormat::JSON::HAS_MEMBER(*request.inputJSON, "flags"))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account flags are required"};
    }

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    AccountFlags flags;
    flags.fromJSON(DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "flags"));

    bool changed = Globals::getIdentityManager()->accounts->changeAccountFlags(authClientDetails, request.jwtToken->getSubject(), accountUUID, flags);

    if (!changed)
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "The account flags could not be updated. It may be that no other admin exists or there was a database issue."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_Accounts::getAccountDisplayName(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account UUID is required"};
    }

    if (!Globals::getIdentityManager()->accounts->doesAccountExist(accountUUID))
    {
        return {HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "The Account does not exist in the system."};
    }

    std::string displayName = Globals::getIdentityManager()->accounts->getAccountDisplayName(accountUUID);

    return boost::json::value(boost::json::object{
        {"displayName", displayName},
    });
}

APIReturn AdminPortal_Endpoints_Accounts::searchAccounts(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    return Globals::getIdentityManager()->accounts->searchAccounts(*request.inputJSON);
}

APIReturn AdminPortal_Endpoints_Accounts::getAccountApplications(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    const std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    std::set<std::string> listAccountApplications = Globals::getIdentityManager()->applications->listAccountApplications(accountUUID);
    std::set<ApplicationScope> directScopes = Globals::getIdentityManager()->applicationScopes->getAccountDirectApplicationScopes(accountUUID);

    // Build the applications the account already belongs to
    boost::json::array applications{};
    for (const std::string &applicationName : listAccountApplications)
    {
        std::set<ApplicationScope> usableScopes = Globals::getIdentityManager()->applicationScopes->getAccountUsableApplicationScopes(applicationName, accountUUID);

        std::set<ApplicationRole> allAppRoles = Globals::getIdentityManager()->applicationRoles->getApplicationRolesList(applicationName);
        std::set<ApplicationRole> usedAppRoles = Globals::getIdentityManager()->accounts->getAccountApplicationRoles(applicationName, accountUUID);

        // Add used roles
        boost::json::array usedRoles{};
        for (const ApplicationRole &role : usedAppRoles)
        {
            DataFormat::JSON::ARRAY_APPEND(usedRoles, role.toJSON());
        }

        // Add available roles (roles that can be added)
        boost::json::array availableRoles{};
        for (const ApplicationRole &role : allAppRoles)
        {
            if (usedAppRoles.find(role) == usedAppRoles.end())
            {
                DataFormat::JSON::ARRAY_APPEND(availableRoles, role.toJSON());
            }
        }

        // Direct scopes assigned to this account
        boost::json::array directScopesOut{};
        for (const ApplicationScope &directApplicationScope : directScopes)
        {
            if (directApplicationScope.appName == applicationName)
            {
                DataFormat::JSON::ARRAY_APPEND(directScopesOut, directApplicationScope.toJSON());
            }
        }

        // Direct scopes not yet assigned (available)
        boost::json::array directScopesLeft{};
        for (const ApplicationScope &scope : Globals::getIdentityManager()->applicationScopes->listApplicationScopes(applicationName))
        {
            if (directScopes.find(scope) == directScopes.end())
            {
                DataFormat::JSON::ARRAY_APPEND(directScopesLeft, scope.toJSON());
            }
        }

        // Usable scopes
        boost::json::array usableScopesOut{};
        for (const ApplicationScope &usableScope : usableScopes)
        {
            DataFormat::JSON::ARRAY_APPEND(usableScopesOut, usableScope.toJSON());
        }

        boost::json::object application{
            {"name",             applicationName},
            // TODO: optimize:
            {"description",      Globals::getIdentityManager()->applications->getApplicationDescription(applicationName)},
            {"icon",             Globals::getIdentityManager()->applications->getApplicationBranding(applicationName).value_or(ApplicationBranding{}).toJSON().at("icon")},
            {"usedRoles",        usedRoles},
            {"availableRoles",   availableRoles},
            {"directScopes",     directScopesOut},
            {"directScopesLeft", directScopesLeft},
            {"usableScopes",     usableScopesOut},
        };
        DataFormat::JSON::ARRAY_APPEND(applications, application);
    }

    // Build the applications the account does not belong to yet
    boost::json::array applicationsLeft{};
    for (const std::string &applicationName : Globals::getIdentityManager()->applications->listApplications())
    {
        if (listAccountApplications.find(applicationName) == listAccountApplications.end())
        {
            boost::json::object application{
                {"name",        applicationName},
                {"description", Globals::getIdentityManager()->applications->getApplicationDescription(applicationName)},
            };
            DataFormat::JSON::ARRAY_APPEND(applicationsLeft, application);
        }
    }

    return boost::json::object{
        {"applications",      applications},
        {"applicationsLeft",  applicationsLeft},
    };
}

APIReturn AdminPortal_Endpoints_Accounts::addAccountToApplication(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (!Globals::getIdentityManager()->applications->addAccountToApplication(authClientDetails, request.jwtToken->getSubject(), appName, accountUUID))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to add the account to the application."};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_Accounts::removeAccountFromApplication(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (!Globals::getIdentityManager()->applications->removeAccountFromApplication(authClientDetails, request.jwtToken->getSubject(), appName, accountUUID))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to remove the account from the application."};
    }
    return response;
}

// This is used for new accounts...
APIReturn AdminPortal_Endpoints_Accounts::listDetailFields(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    boost::json::array fieldsArray{};

    std::map<std::string, AccountDetailField> fields = Globals::getIdentityManager()->accounts->listAccountDetailFields();
    for (const auto &fieldPair : fields)
    {
        boost::json::object accountDetailFieldJSON = fieldPair.second.toJSON();
        accountDetailFieldJSON["fieldName"] = fieldPair.first;
        fieldsArray.push_back(accountDetailFieldJSON);
    }

    *response.responseJSON() = fieldsArray;
    return response;
}

/** @brief Return configured field groups, including empty groups. */
APIReturn AdminPortal_Endpoints_Accounts::listAccountDetailFieldGroups(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    boost::json::array groups;
    const auto storedGroups = Globals::getIdentityManager()->accounts->listAccountDetailFieldGroups();
    if (!storedGroups)
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Failed to load account field groups."};
    }
    for (const auto &group : *storedGroups)
    {
        groups.push_back(group.toJSON());
    }
    return groups;
}

/** @brief Create a group; reject invalid or duplicate names. */
APIReturn AdminPortal_Endpoints_Accounts::createAccountDetailFieldGroup(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    const auto name = DataFormat::JSON::ASSTRING(*request.inputJSON, "groupName", "");
    if (!Globals::getIdentityManager()->accounts->createAccountDetailFieldGroup(authClientDetails, request.jwtToken->getSubject(), name))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "invalid_group", "Cannot create group. Use a unique, trimmed name of 1 to 256 bytes without control characters."};
    }
    return {};
}

/** @brief Rename the group atomically with every field assignment. */
APIReturn AdminPortal_Endpoints_Accounts::renameAccountDetailFieldGroup(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    const auto name = DataFormat::JSON::ASSTRING(*request.inputJSON, "groupName", "");
    const auto newName = DataFormat::JSON::ASSTRING(*request.inputJSON, "newName", "");
    if (newName.empty() || !Globals::getIdentityManager()->accounts->changeAccountDetailFieldGroup(authClientDetails, request.jwtToken->getSubject(), name, newName))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "invalid_group", "Cannot rename group. Check that it exists and the new name is valid and unique."};
    }
    return {};
}

/** @brief Remove only the grouping metadata, preserving the fields and account data. */
APIReturn AdminPortal_Endpoints_Accounts::removeAccountDetailFieldGroup(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    const auto name = DataFormat::JSON::ASSTRING(*request.inputJSON, "groupName", "");
    if (!Globals::getIdentityManager()->accounts->changeAccountDetailFieldGroup(authClientDetails, request.jwtToken->getSubject(), name, ""))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "invalid_group", "Cannot remove group. Move all its fields to another group first."};
    }
    return {};
}

/** @brief Persist a group move without altering the order of its fields. */
APIReturn AdminPortal_Endpoints_Accounts::moveAccountDetailFieldGroup(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    const auto name = DataFormat::JSON::ASSTRING(*request.inputJSON, "groupName", "");
    const auto direction = DataFormat::JSON::ASSTRING(*request.inputJSON, "direction", "");
    if (direction != "up" && direction != "down")
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_direction", "Direction must be up or down."};
    }
    if (!Globals::getIdentityManager()->accounts->moveAccountDetailFieldGroup(authClientDetails, request.jwtToken->getSubject(), name, direction == "up"))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "group_not_moved", "Cannot move the account field group."};
    }
    return {};
}

APIReturn AdminPortal_Endpoints_Accounts::searchFields(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    return Globals::getIdentityManager()->accounts->searchFields(*request.inputJSON);
}

APIReturn AdminPortal_Endpoints_Accounts::createAccountDetailField(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    AccountDetailField fieldDetails;
    fieldDetails.fromJSON(*request.inputJSON);
    if (fieldDetails.groupName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_group", "Every field must belong to a group."};
    }
    if (!AccountImage::validDefinition(fieldDetails))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_image_policy", "Image fields require valid image limits and cannot be unique or used to log in."};
    }
    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }
    if (!Globals::getIdentityManager()->accounts->createAccountDetailField(authClientDetails, request.jwtToken->getSubject(), fieldName, fieldDetails))
    {
        return {HTTP::Status::Code::S_409_CONFLICT, "field_not_created", "Cannot create field. Check that its key is unique and its group still exists."};
    }

    return response;
}

AdminPortal_Endpoints_Accounts::APIReturn AdminPortal_Endpoints_Accounts::updateAccountDetailField(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    AccountDetailField fieldDetails;
    fieldDetails.fromJSON(*request.inputJSON);
    if (fieldDetails.groupName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_group", "Every field must belong to a group."};
    }
    if (!AccountImage::validDefinition(fieldDetails))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_image_policy", "Image fields require valid image limits and cannot be unique or used to log in."};
    }
    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }

    auto result = Globals::getIdentityManager()->accounts->updateAccountDetailField(authClientDetails, request.jwtToken->getSubject(), fieldName, fieldDetails);
    switch (result)
    {
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::SUCCESS:
        return {};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::FIELD_NOT_FOUND:
        return {HTTP::Status::Code::S_404_NOT_FOUND, "field_not_found", "Field not found"};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::INVALID_GROUP:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_group", "Select an existing group. Every field must belong to a group."};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::LAST_LOGIN_IDENTIFIER:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "last_login_identifier", "Cannot disable the last login identifier field"};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::DUPLICATE_VALUES_FOR_UNIQUE_FIELD:
        return {HTTP::Status::Code::S_409_CONFLICT, "duplicate_values_for_unique_field", "Cannot enable unique constraint: duplicate values already exist for this field"};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::LOGIN_IDENTIFIER_VALUE_CONFLICT:
        return {HTTP::Status::Code::S_409_CONFLICT, "login_identifier_value_conflict", "Cannot enable isLoginIdentifier: value would conflict with existing login identifier values across accounts"};
    case IdentityManager::Accounts::UpdateAccountDetailFieldResult::DB_ERROR:
    default:
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Failed to update account detail field"};
    }
}

APIReturn AdminPortal_Endpoints_Accounts::removeAccountDetailField(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }

    auto result = Globals::getIdentityManager()->accounts->removeAccountDetailField(authClientDetails, request.jwtToken->getSubject(), fieldName);
    switch (result)
    {
    case IdentityManager::Accounts::RemoveAccountDetailFieldResult::SUCCESS:
        return {};
    case IdentityManager::Accounts::RemoveAccountDetailFieldResult::FIELD_NOT_FOUND:
        return {HTTP::Status::Code::S_404_NOT_FOUND, "field_not_found", "Field not found"};
    case IdentityManager::Accounts::RemoveAccountDetailFieldResult::LAST_LOGIN_IDENTIFIER:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "last_login_identifier", "Cannot remove the last login identifier field"};
    case IdentityManager::Accounts::RemoveAccountDetailFieldResult::DB_ERROR:
    default:
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Failed to remove account detail field"};
    }
}

APIReturn AdminPortal_Endpoints_Accounts::getAccountDetailField(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }
    std::optional<AccountDetailField> field = Globals::getIdentityManager()->accounts->getAccountDetailField(fieldName);
    if (!field)
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "field_not_found", "Field not found"};
    }

    return field.value().toJSON();
}

APIReturn AdminPortal_Endpoints_Accounts::moveAccountDetailFieldUp(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }

    if (!Globals::getIdentityManager()->accounts->moveAccountDetailFieldUp(authClientDetails, request.jwtToken->getSubject(), fieldName))
    {
        return {HTTP::Status::Code::S_404_NOT_FOUND, "field_not_found", "Field not found"};
    }

    return {};
}

APIReturn AdminPortal_Endpoints_Accounts::moveAccountDetailFieldDown(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string fieldName(DataFormat::JSON::ASSTRING((*request.inputJSON), "fieldName", ""));
    if (fieldName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Field Key Name is Empty"};
    }

    if (!Globals::getIdentityManager()->accounts->moveAccountDetailFieldDown(authClientDetails, request.jwtToken->getSubject(), fieldName))
    {
        return {HTTP::Status::Code::S_404_NOT_FOUND, "field_not_found", "Field not found"};
    }

    return {};
}

APIReturn AdminPortal_Endpoints_Accounts::getAccountDetailFieldsValues(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string accountUUID(DataFormat::JSON::ASSTRING((*request.inputJSON), "accountUUID", ""));
    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account Name is Empty"};
    }

    std::map<std::string, AccountDetailFieldValue> fieldValues = Globals::getIdentityManager()->accounts->getAccountDetailFieldValues(accountUUID);

    std::vector<std::pair<std::string, AccountDetailFieldValue>> sortedFieldValues(fieldValues.begin(), fieldValues.end());
    std::sort(sortedFieldValues.begin(),
              sortedFieldValues.end(),
              [](const std::pair<std::string, AccountDetailFieldValue> &a, const std::pair<std::string, AccountDetailFieldValue> &b) { return std::make_tuple(a.second.groupName.empty(), a.second.groupOrderPriority, a.second.groupName, a.second.orderPriority, a.first)
                  < std::make_tuple(b.second.groupName.empty(), b.second.groupOrderPriority, b.second.groupName, b.second.orderPriority, b.first); });

    boost::json::array result{};
    for (const auto &fieldValue : sortedFieldValues)
    {
        DataFormat::JSON::ARRAY_APPEND(result, fieldValue.second.toJSON());
    }
    return result;
}

APIReturn AdminPortal_Endpoints_Accounts::updateAccountDetailFieldsValues(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string accountUUID(DataFormat::JSON::ASSTRING((*request.inputJSON), "accountUUID", ""));
    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account Name is Empty"};
    }

    // Get the list of field values from input
    boost::json::value fieldValuesArray = DataFormat::JSON::MEMBER_OR_NULL(*request.inputJSON, "fieldValues");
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
        std::string fieldName(DataFormat::JSON::ASSTRING(i, "name", ""));
        std::string fieldValue(DataFormat::JSON::ASSTRING(i, "value", ""));
        if (!fieldName.empty())
        {
            fieldValues[fieldName] = fieldValue;
        }
    }

    // Update account detail fields values
    UpdateAccountDetailFieldValuesResult result = Globals::getIdentityManager()->accounts->updateAccountDetailFieldValues(authClientDetails,
                                                                                                                          request.jwtToken->getSubject(),
                                                                                                                          accountUUID,
                                                                                                                          fieldValues,
                                                                                                                          true);

    switch (result.status)
    {
    case UpdateAccountDetailFieldValuesResult::Status::SUCCESS:
        return response;

    case UpdateAccountDetailFieldValuesResult::Status::INVALID_FIELD:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_field", "One or more field names do not exist: " + boost::algorithm::join(result.duplicateFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::PERMISSION_DENIED:
        return {HTTP::Status::Code::S_403_FORBIDDEN, "permission_denied", "User lacks permission to edit one or more fields"};

    case UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_image", "Invalid image. Use a static JPEG, PNG or GIF within the configured limits."};

    case UpdateAccountDetailFieldValuesResult::Status::REGEX_VALIDATION_FAILED:
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "regex_validation_failed", "One or more values failed regex validation: " + boost::algorithm::join(result.regexInvalidFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_LOGIN_IDENTIFIER:
        return {HTTP::Status::Code::S_409_CONFLICT, "duplicate_login_identifier", "Login identifier conflict for fields: " + boost::algorithm::join(result.duplicateFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_UNIQUE_FIELD:
        return {HTTP::Status::Code::S_409_CONFLICT, "duplicate_unique_field", "Unique field conflict for fields: " + boost::algorithm::join(result.uniqueInvalidFields, ", ")};

    case UpdateAccountDetailFieldValuesResult::Status::DB_ERROR:
    default:
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "db_error", "Database error while updating account detail fields values"};
    }
}

APIReturn AdminPortal_Endpoints_Accounts::removeAccount(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;
    std::string accountUUID(DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account name is required"};
    }

    if (!Globals::getIdentityManager()->accounts->removeAccount(authClientDetails, request.jwtToken->getSubject(), accountUUID))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to remove the account."};
    }

    return response;
}
