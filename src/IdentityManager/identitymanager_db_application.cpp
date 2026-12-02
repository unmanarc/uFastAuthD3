#include <Mantids30/DataFormat/JSON/json_convert.h>
#include <Mantids30/DataFormat/JSON/json_detail.h>
#include "identitymanager_db.h"
#include "globals.h"
#include <Mantids30/Core/Helpers/propertytree.h>
#include <Mantids30/Core/Helpers/encoders.h>



#include <Mantids30/DataFormat/JSON/datatables.h>
#include <Mantids30/Core/Memory/a_bool.h>
#include <Mantids30/Core/Memory/a_bin.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_int32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_uint32.h>
#include <Mantids30/Core/Memory/a_uint64.h>
#include <Mantids30/Core/Memory/a_var.h>
#include <optional>

using namespace Mantids30::Core::Memory;
using namespace Mantids30::DB::Common;
using namespace Mantids30::Core::Helpers;
using namespace Mantids30;

std::optional<ApplicationBranding> IdentityManager_DB::Applications_DB::getApplicationBranding(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    Abstract::BINARY icon, logo;
    if (!_parent->m_sqlConnector->qSelectSingleRow("SELECT appIcon, appLogo FROM iam.applications WHERE appName=:appName;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}}, {&icon, &logo}))
    {
        return std::nullopt;
    }
    ApplicationBranding result;
    result.icon = icon.isNull() ? "" : ApplicationBranding::imageDataURL(icon.toString());
    result.logo = logo.isNull() ? "" : ApplicationBranding::imageDataURL(logo.toString());
    return result;
}

bool IdentityManager_DB::Applications_DB::updateApplicationBranding(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                   std::string_view appName, const ApplicationBranding &branding)
{
    // Validate again at the storage boundary so internal callers cannot persist unsafe image URLs.
    boost::json::object patch;
    if (branding.icon.has_value())
    {
        patch["icon"] = branding.toJSON().at("icon");
    }
    if (branding.logo.has_value())
    {
        patch["logo"] = branding.toJSON().at("logo");
    }
    ApplicationBranding validated;
    if (validated.fromJSON(patch).has_value())
    {
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    // STRING parameters preserve byte lengths, including embedded NULs. Cast to BLOB at the SQL boundary.
    const auto icon = branding.icon && !branding.icon->empty() ? Encoders::decodeFromBase64(branding.icon->substr(branding.icon->find(',') + 1)) : "";
    const auto logo = branding.logo && !branding.logo->empty() ? Encoders::decodeFromBase64(branding.logo->substr(branding.logo->find(',') + 1)) : "";
    if (!_parent->m_sqlConnector->qSelectSingleRow("SELECT 1 FROM iam.applications WHERE appName=:appName;", {{":appName", MAKE_VAR(STRING, appName)}}, {}))
    {
        return false;
    }
    // Empty images become SQL NULL; omitted fields never overwrite concurrent changes.
    const bool result = _parent->m_sqlConnector->qExecuteEx(
        "UPDATE iam.applications SET appIcon=CASE WHEN :hasIcon THEN CAST(NULLIF(:icon, '') AS BLOB) ELSE appIcon END, "
        "appLogo=CASE WHEN :hasLogo THEN CAST(NULLIF(:logo, '') AS BLOB) ELSE appLogo END WHERE appName=:appName;",
        {{":appName", MAKE_VAR(STRING, appName)}, {":hasIcon", MAKE_VAR(BOOL, branding.icon.has_value())},
         {":hasLogo", MAKE_VAR(BOOL, branding.logo.has_value())}, {":icon", MAKE_VAR(STRING, icon)}, {":logo", MAKE_VAR(STRING, logo)}});
    if (result && !patch.empty())
    {
        // Never put image payloads in security logs.
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Updated application branding", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::createApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view applicationDescription,
                                                            std::string_view appURL, std::string_view apiKey, std::string_view creatorAccountUUID, const ApplicationAttributes &appAttributes,
                                                            bool initializeDefaultValues)
{
    bool tokenInsertSuccess;
    {
        std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

        // Insert into iam.applications.
        bool appInsertSuccess = _parent->m_sqlConnector
                                    ->qExecuteEx("INSERT INTO iam.applications (`appName`, `f_appCreatorAccountUUID`, `appDescription`, `apiKey`, `appAttributesJSON`) VALUES (:appName, "
                                                 ":appCreatorAccountUUID, :description, :apiKey, :appAttributesJSON);",
                                                 {{":appName", MAKE_VAR(STRING, appName)},
                                                  {":appCreatorAccountUUID", MAKE_VAR(STRING, creatorAccountUUID)},
                                                  {":description", MAKE_VAR(STRING, applicationDescription)},
                                                  {":apiKey", MAKE_VAR(STRING, Encoders::encodeToBase64Obf(apiKey))},
                                                  {":appAttributesJSON", MAKE_VAR(STRING, DataFormat::JSON::toString(appAttributes.toJSON()))}});

        // If the insertion is successful, insert another row default values into iam.applicationsAuthSettings.
        if (appInsertSuccess)
        {
            std::string randomSecret = *Mantids30::Core::Helpers::Random::createRandomString(64);
            tokenInsertSuccess = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationsAuthSettings (`f_appName`, `accessTokenSigningKey`, `accessTokenValidationKey`) "
                                                                     "VALUES (:appName, :signingKey, :validationKey);",
                                                                     {{":appName", MAKE_VAR(STRING, appName)},
                                                                      {":signingKey", MAKE_VAR(STRING, Core::Helpers::Encoders::encodeToBase64Obf(randomSecret, 0x8A376C54D999F187))},
                                                                      {":validationKey", MAKE_VAR(STRING, Core::Helpers::Encoders::encodeToBase64Obf(randomSecret, 0x8A376C54D999F187))}});
        }
        else
        {
            return false;
        }
    }

    if (tokenInsertSuccess && initializeDefaultValues)
    {
        if (!setApplicationWebLoginCallbackURI(clientDetails, performedBy, appName, std::string(appURL) + "/auth/api/v1/callback"))
        {
            return false;
        }
        if (!addWebLoginOriginURLToApplication(clientDetails, performedBy, appName, appURL))
        {
            return false;
        }
        if (!addWebLoginAllowedRedirectURIToApplication(clientDetails, performedBy, appName, std::string(appURL) + "/"))
        {
            return false;
        }
        if (!updateWebLoginDefaultRedirectURIForApplication(clientDetails, performedBy, appName, std::string(appURL) + "/"))
        {
            return false;
        }
    }

    if (tokenInsertSuccess)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::CREATE, "Created application", performedBy, clientDetails);
    }

    return tokenInsertSuccess;
}

bool IdentityManager_DB::Applications_DB::removeApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applications WHERE `appName`=:appName;", {{":appName", MAKE_VAR(STRING, appName)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::DELETE, "Removed application", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::doesApplicationExist(std::string_view appName)
{
    bool result = false;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    result = _parent->m_sqlConnector->qSelectSingleRow("SELECT `appDescription` FROM iam.applications WHERE `appName`=:appName LIMIT 1;", {{":appName", MAKE_VAR(STRING, appName)}}, {});
    return result;
}

bool IdentityManager_DB::Applications_DB::updateApplicationAttributes(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                      const ApplicationAttributes &appAttributes)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    if (!appAttributes.defaultRegistrationRole.empty())
    {
        Abstract::STRING role;
        if (!_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT roleName FROM iam.applicationRoles WHERE f_appName=:app AND roleName=:role;",
            {{":app", MAKE_VAR(STRING, appName)}, {":role", MAKE_VAR(STRING, appAttributes.defaultRegistrationRole)}}, {&role}))
        {
            return false;
        }
    }
    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applications SET "
                                                      "`appAttributesJSON`=:appAttributesJSON WHERE `appName`=:appName;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":appAttributesJSON", MAKE_VAR(STRING, DataFormat::JSON::toString(appAttributes.toJSON()))}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Updated attributes: " + appAttributes.toString(), performedBy, clientDetails);
    }
    return result;
}

std::optional<IdentityManager::Applications::ApplicationAttributes> IdentityManager_DB::Applications_DB::getApplicationAttributes(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    Abstract::STRING appAttributesJSON;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `appAttributesJSON` "
                                                  "FROM iam.applications WHERE `appName`=:appName LIMIT 1;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}},
                                                  {&appAttributesJSON}))
    {
        IdentityManager::Applications::ApplicationAttributes attrs;
        boost::json::value root;
        DataFormat::JSON::Reader reader;
        reader.parse(appAttributesJSON.getValue(), root);
        attrs.fromJSON(root);
        // Older User Portal definitions inherit automatic enrollment until explicitly configured.
        if (appName == IAM_USRPORTAL_APPNAME && !DataFormat::JSON::HAS_MEMBER(root, "enrollOnRegistration"))
        {
            attrs.enrollOnRegistration = true;
        }
        return attrs;
    }
    return std::nullopt;
}

std::string IdentityManager_DB::Applications_DB::getApplicationDescription(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING description;
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `appDescription` FROM iam.applications WHERE `appName`=:appName LIMIT 1;", {{":appName", MAKE_VAR(STRING, appName)}}, {&description}))
    {
        return description.getValue();
    }
    return "";
}

std::string IdentityManager_DB::Applications_DB::getApplicationAPIKey(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING apiKey;
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `apiKey` FROM iam.applications WHERE `appName`=:appName LIMIT 1;", {{":appName", MAKE_VAR(STRING, appName)}}, {&apiKey}))
    {
        auto result = Encoders::decodeFromBase64Obf(apiKey.getValue());
        return result;
    }
    return "";
}

bool IdentityManager_DB::Applications_DB::updateApplicationAPIKey(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view apiKey)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applications SET `apiKey`=:apiKey WHERE `appName`=:appName;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":apiKey", MAKE_VAR(STRING, Encoders::encodeToBase64Obf(apiKey))}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Updated API key", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::updateApplicationDescription(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                       std::string_view applicationDescription)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applications SET `appDescription`=:description WHERE `appName`=:appName;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":description", MAKE_VAR(STRING, applicationDescription)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Updated description", performedBy, clientDetails);
    }
    return result;
}

std::string IdentityManager_DB::Applications_DB::getApplicationNameByAPIKey(std::string_view apiKey)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    Abstract::STRING appName;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `appName` FROM iam.applications WHERE `apiKey` = :encodedApiKey LIMIT 1;",
                                                  {
                                                      {":encodedApiKey", MAKE_VAR(STRING, Encoders::encodeToBase64Obf(apiKey))},
                                                  },
                                                  {&appName}))
    {
        return appName.getValue();
    }
    return "";
}

std::set<std::string> IdentityManager_DB::Applications_DB::listApplications()
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING sAppName;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `appName` FROM iam.applications;", {}, {&sAppName});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(sAppName.getValue());
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::isApplicationAdmin(std::string_view appName, std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::BOOL isAppAdmin;
    if (!_parent->m_sqlConnector->qSelectSingleRow("SELECT `isAppAdmin` FROM iam.applicationAccounts "
                                                   "JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0 WHERE "
                                                   "`f_accountUUID`=:accountUUID AND `f_appName`=:appName;",
                                                   {{":appName", MAKE_VAR(STRING, appName)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                   {&isAppAdmin}))
    {
        return false;
    }

    return !isAppAdmin.isNull() && isAppAdmin.getValue();
}

bool IdentityManager_DB::Applications_DB::validateApplicationAccount(std::string_view appName, std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    return _parent->m_sqlConnector->qSelectSingleRow("SELECT `f_appName` FROM iam.applicationAccounts "
                                                     "JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0 "
                                                     "WHERE `f_accountUUID`=:accountUUID AND `f_appName`=:appName;",
                                                     {{":appName", MAKE_VAR(STRING, appName)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                     {});
}
std::set<std::string> IdentityManager_DB::Applications_DB::listApplicationAdmins(std::string_view appName)
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING accountUUID;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `f_accountUUID` FROM iam.applicationAccounts "
                                                                "JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0 "
                                                                "WHERE `f_appName`=:appName AND `isAppAdmin`='1';",
                                                                {{":appName", MAKE_VAR(STRING, appName)}},
                                                                {&accountUUID});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(accountUUID.getValue());
    }

    return result;
}

std::set<std::string> IdentityManager_DB::Applications_DB::listApplicationAccounts(std::string_view appName)
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING accountUUID;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `f_accountUUID` FROM iam.applicationAccounts "
                                                                "JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0 WHERE `f_appName`=:appName;",
                                                                {{":appName", MAKE_VAR(STRING, appName)}},
                                                                {&accountUUID});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(accountUUID.getValue());
    }

    return result;
}

std::set<std::string> IdentityManager_DB::Applications_DB::listAccountApplications(std::string_view accountUUID)
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING applicationName;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `f_appName` FROM iam.applicationAccounts "
                                                                "JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0 WHERE `f_accountUUID`=:accountUUID;",
                                                                {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                                {&applicationName});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(applicationName.getValue());
    }

    return result;
}

bool IdentityManager_DB::Applications_DB::_addAccountToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID)
{
    bool result = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationAccounts (`f_accountUUID`,`f_appName`) VALUES(:accountUUID,:appName);",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::ASSIGN_ACCOUNT, "Assigned account '" + std::string(accountUUID) + "'", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::addAccountToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _addAccountToApplication(clientDetails, performedBy, appName, accountUUID);
}

bool IdentityManager_DB::Applications_DB::removeAccountFromApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    bool result = _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applicationAccounts WHERE `f_appName`=:appName AND `f_accountUUID`=:accountUUID;",
                                                   {{":appName", MAKE_VAR(STRING, appName)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::REVOKE_ACCOUNT, "Revoked account '" + std::string(accountUUID) + "'", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::_setAccountAsApplicationAdmin(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID,
                                                                        bool isAppAdmin)
{
    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applicationAccounts SET `isAppAdmin`=:isAppAdmin WHERE `f_accountUUID`=:accountUUID AND `f_appName`=:appName;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":isAppAdmin", MAKE_VAR(BOOL, isAppAdmin)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Set account '" + std::string(accountUUID) + "' as admin=" + std::to_string(isAppAdmin), performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::setAccountAsApplicationAdmin(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID,
                                                                       bool isAppAdmin)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _setAccountAsApplicationAdmin(clientDetails, performedBy, appName, accountUUID, isAppAdmin);
}

/** @brief Search and paginate the application directory using DataTables filters. */
boost::json::value IdentityManager_DB::Applications_DB::searchApplications(const boost::json::value &dataTablesFilters)
{
    boost::json::object result{
        {"data", boost::json::array{}},
        // DataTables:
        {"draw", DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters,"draw")},
    };
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    uint64_t offset = DataFormat::JSON::ASUINT64(dataTablesFilters, "start", 0);
    uint64_t limit = DataFormat::JSON::ASUINT64(dataTablesFilters, "length", 0);

    // Apply the requested DataTables column ordering.
    std::string orderByStatement = DataFormat::JSON::DataTables::getOrderByStatement(dataTablesFilters);

    // Extract the search value from dataTablesFilters
    std::string searchValue (DataFormat::JSON::ASSTRING(DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters,"search"), "value", ""));
    std::string whereFilters;

    // Build the SQL query with WHERE clause for DataTables search
    std::string sqlQueryStr = R"(
        SELECT `appName`, `f_appCreatorAccountUUID`, `appDescription`, `appIcon`,
            (SELECT COUNT(*) FROM iam.applicationAccounts
                JOIN iam.accounts a ON a.accountUUID=f_accountUUID AND a.isDeleted=0
                WHERE `f_appName` = iam.applications.`appName`) AS `registeredAccounts`
        FROM iam.applications
        WHERE 1=1
        )";

    // The filtering helper targets the last WHERE clause. Keep an outer WHERE
    // so search filters affect applications, not the registered-account subquery.

    // Add WHERE clause for search term if provided
    if (!searchValue.empty())
    {
        searchValue = "%" + searchValue + "%";
        whereFilters += "appName LIKE :SEARCHWORDS OR appDescription LIKE :SEARCHWORDS OR f_appCreatorAccountUUID LIKE :SEARCHWORDS";
    }

    {
        Abstract::STRING appName, appCreatorAccountUUID, appDescription;
        Abstract::BINARY appIcon;
        Abstract::INT32 registeredAccounts;
        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelectWithFilters(sqlQueryStr,
                                                                               whereFilters,
                                                                               {{":SEARCHWORDS", MAKE_VAR(STRING, searchValue)}},
                                                                               {&appName, &appCreatorAccountUUID, &appDescription, &appIcon, &registeredAccounts},
                                                                               orderByStatement, // Order by
                                                                               limit,            // LIMIT
                                                                               offset            // OFFSET
        );

        while (i && i->isSuccessful() && i->step())
        {
            boost::json::object rowData{
                {"appCreatorAccountUUID", appCreatorAccountUUID.toString()},
            };
            boost::json::object row{
                {"appName",              appName.toString()},
                {"appDescription",       appDescription.toString()},
                {"icon",                 appIcon.isNull() ? boost::json::value(nullptr) : boost::json::value(ApplicationBranding::imageDataURL(appIcon.toString()))},
                {"registeredAccounts",   registeredAccounts.getValue()},
                {"DT_RowData",           rowData},
            };

            result["data"].as_array().push_back(row);
        }

        if (i)
        {
            result["recordsTotal"] = i->getTotalRecordsCount();
            result["recordsFiltered"] = i->getFilteredRecordsCount();
        }
    }

    // Now fill creator displayName for each application (after the query scope ended to avoid DB blocking)
    // Iterate the non-const array so we can mutate each row (ASARRAY_OR_EMPTY returns a const array).
    for (boost::json::value &row : result["data"].as_array())
    {
        boost::json::object &rowObj = row.as_object();
        // DT_RowData is a boost::json::object, so access it via as_object()
        boost::json::object &rowData = rowObj["DT_RowData"].as_object();
        std::string creatorAccountUUID(std::string_view(rowData["appCreatorAccountUUID"].as_string()));
        if (!creatorAccountUUID.empty() && creatorAccountUUID != "00000000-0000-4000-8000-000000000000")
        {
            rowData["appCreatorDisplayName"] = _parent->accounts->getAccountDisplayName(creatorAccountUUID);
        }
        else
        {
            rowData["appCreatorDisplayName"] = "SYSTEM";
        }
    }

    return result;
}

std::vector<AccountApplicationInfo> IdentityManager_DB::Applications_DB::listAccountApplicationsFullInfo(std::string_view accountUUID)
{
    std::vector<AccountApplicationInfo> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Query 1: Obtener apps basicas con JOIN
    {
        Abstract::STRING appName, appDescription;
        Abstract::BINARY appIcon;
        Abstract::BOOL isAppAdmin;
        Abstract::DATETIME enrollmentDate;

        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT a.`f_appName`, ap.`appDescription`, a.`isAppAdmin`, a.`enrollmentDate`, ap.`appIcon` "
                                                                    "FROM iam.applicationAccounts a "
                                                                    "JOIN iam.applications ap ON a.`f_appName` = ap.`appName` "
                                                                    "JOIN iam.accounts account ON account.accountUUID=a.f_accountUUID AND account.isDeleted=0 "
                                                                    "WHERE a.`f_accountUUID` = :accountUUID;",
                                                                    {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                                    {&appName, &appDescription, &isAppAdmin, &enrollmentDate, &appIcon});

        while (i && i->isSuccessful() && i->step())
        {
            AccountApplicationInfo info;
            info.appName = appName.getValue();
            info.appDescription = appDescription.getValue();
            info.appIcon = appIcon.isNull() ? "" : ApplicationBranding::imageDataURL(appIcon.toString());
            info.isAppAdmin = isAppAdmin.getValue();
            info.enrollmentDate = enrollmentDate.getValue();

            result.push_back(info);
        }
    }

    for (AccountApplicationInfo &info : result)
    {
        // Query 2: Obtener roles del account en esta app
        {
            Abstract::STRING roleName;
            std::shared_ptr<Query> j = _parent->m_sqlConnector->qSelect("SELECT `f_roleName` FROM iam.applicationRolesAccounts "
                                                                        "WHERE `f_accountUUID` = :accountUUID AND `f_appName` = :appName;",
                                                                        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, info.appName)}},
                                                                        {&roleName});

            while (j && j->isSuccessful() && j->step())
            {
                std::string currentRole = roleName.getValue();
                info.roles.insert(currentRole);
            }
        }

        for (const std::string &currentRole : info.roles)
        {
            // Query 3: Obtener scopes de este rol
            Abstract::STRING scopeId;
            std::shared_ptr<Query> k = _parent->m_sqlConnector->qSelect("SELECT `f_scopeId` FROM iam.applicationRolesScopes "
                                                                        "WHERE `f_appName` = :appName AND `f_roleName` = :roleName;",
                                                                        {{":appName", MAKE_VAR(STRING, info.appName)}, {":roleName", MAKE_VAR(STRING, currentRole)}},
                                                                        {&scopeId});

            while (k && k->isSuccessful() && k->step())
            {
                std::string scope = scopeId.getValue();
                info.allScopes.insert(scope);
            }
        }

        {
            // Query 4: Obtener scopes directos del account en esta app
            // desde iam.applicationScopeAccounts unido con iam.applicationScopes
            Abstract::STRING scopeId;
            std::shared_ptr<Query> l = _parent->m_sqlConnector->qSelect("SELECT `f_scopeId` FROM iam.applicationScopeAccounts  WHERE `f_accountUUID` = :accountUUID AND `f_appName` = :appName;",
                                                                        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, info.appName)}},
                                                                        {&scopeId});

            while (l && l->isSuccessful() && l->step())
            {
                std::string scope = scopeId.getValue();
                info.directScopes.insert(scope);
                info.allScopes.insert(scope); // También en allScopes (unión)
            }
        }
    }

    return result;
}

bool IdentityManager_DB::Applications_DB::addWebLoginAllowedRedirectURIToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                                     std::string_view loginRedirectURI)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationsWebLoginAllowedRedirectURIs (`f_appName`, `loginRedirectURI`) VALUES (:appName, :loginRedirectURI);",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":loginRedirectURI", MAKE_VAR(STRING, loginRedirectURI)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::CREATE, "Added redirect URI '" + std::string(loginRedirectURI) + "'", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::removeWebLoginAllowedRedirectURIToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                                        std::string_view loginRedirectURI)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applicationsWebLoginAllowedRedirectURIs WHERE `f_appName`=:appName AND `loginRedirectURI`=:loginRedirectURI;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":loginRedirectURI", MAKE_VAR(STRING, loginRedirectURI)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::DELETE, "Removed redirect URI '" + std::string(loginRedirectURI) + "'", performedBy, clientDetails);
    }
    return result;
}

std::set<std::string> IdentityManager_DB::Applications_DB::listWebLoginAllowedRedirectURIsFromApplication(std::string_view appName, bool resolveAppVars)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING loginRedirectURI;
    std::set<std::string> redirectURIs;

    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `loginRedirectURI` FROM iam.applicationsWebLoginAllowedRedirectURIs WHERE `f_appName`=:appName;",
                                                                {{":appName", MAKE_VAR(STRING, appName)}},
                                                                {&loginRedirectURI});
    while (i && i->isSuccessful() && i->step())
    {
        redirectURIs.insert(resolveAppVars ? resolveApplicationURL(loginRedirectURI.getValue()) : loginRedirectURI.getValue());
    }
    return redirectURIs;
}

bool IdentityManager_DB::Applications_DB::updateWebLoginDefaultRedirectURIForApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                                         std::string_view loginRedirectURI)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("INSERT OR REPLACE INTO iam.applicationsWebLoginDefaultRedirectURI (`f_appName`, `f_loginRedirectURI`) VALUES (:appName, :loginRedirectURI);",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":loginRedirectURI", MAKE_VAR(STRING, loginRedirectURI)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Set default redirect URI '" + std::string(loginRedirectURI) + "'", performedBy, clientDetails);
    }
    return result;
}

std::string IdentityManager_DB::Applications_DB::getWebLoginDefaultRedirectURIForApplication(std::string_view appName, bool resolveAppVars)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING loginRedirectURI;
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `f_loginRedirectURI` FROM iam.applicationsWebLoginDefaultRedirectURI WHERE `f_appName`=:appName;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}},
                                                  {&loginRedirectURI}))
    {
        return resolveAppVars ? resolveApplicationURL(loginRedirectURI.getValue()) : loginRedirectURI.getValue();
    }
    return "";
}

bool IdentityManager_DB::Applications_DB::setApplicationWebLoginCallbackURI(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                            std::string_view callbackURI)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    bool result = false;

    // Delete existing callback URI for the application if it exists
    _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applicationsLoginCallbackURI WHERE `f_appName`=:appName;", {{":appName", MAKE_VAR(STRING, appName)}});

    // Insert new callback URI
    result = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationsLoginCallbackURI (`f_appName`, `callbackURI`) VALUES (:appName, :callbackURI);",
                                              {{":appName", MAKE_VAR(STRING, appName)}, {":callbackURI", MAKE_VAR(STRING, callbackURI)}});

    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::UPDATE, "Set callback URI '" + std::string(callbackURI) + "'", performedBy, clientDetails);
    }

    return result;
}
std::string IdentityManager_DB::Applications_DB::getApplicationCallbackURI(std::string_view appName, bool resolveAppVars)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING callbackURI;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `callbackURI` FROM iam.applicationsLoginCallbackURI WHERE `f_appName`=:appName LIMIT 1;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}},
                                                  {&callbackURI}))
    {
        return resolveAppVars ? resolveApplicationURL(callbackURI.getValue()) : callbackURI.getValue();
    }

    // Return an empty string if no callback URI is found
    return "";
}

bool IdentityManager_DB::Applications_DB::addWebLoginOriginURLToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view originUrl)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationsWebLoginOrigins (`f_appName`, `originUrl`) VALUES (:appName, :originUrl);",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":originUrl", MAKE_VAR(STRING, originUrl)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::CREATE, "Added origin URL '" + std::string(originUrl) + "'", performedBy, clientDetails);
    }
    return result;
}

bool IdentityManager_DB::Applications_DB::removeWebLoginOriginURLToApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                               std::string_view originUrl)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    bool result = _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applicationsWebLoginOrigins WHERE `f_appName`=:appName AND `originUrl`=:originUrl;",
                                                      {{":appName", MAKE_VAR(STRING, appName)}, {":originUrl", MAKE_VAR(STRING, originUrl)}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(appName, SecurityEventAction::DELETE, "Removed origin URL '" + std::string(originUrl) + "'", performedBy, clientDetails);
    }
    return result;
}

std::set<std::string> IdentityManager_DB::Applications_DB::listWebLoginOriginUrlsFromApplication(std::string_view appName, bool resolveAppVars)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING originUrl;
    std::set<std::string> originUrls;

    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `originUrl` FROM iam.applicationsWebLoginOrigins WHERE `f_appName`=:appName;",
                                                                {{":appName", MAKE_VAR(STRING, appName)}},
                                                                {&originUrl});
    while (i && i->isSuccessful() && i->step())
    {
        originUrls.insert(resolveAppVars ? resolveApplicationURL(originUrl.getValue()) : originUrl.getValue());
    }
    return originUrls;
}

bool IdentityManager_DB::Applications_DB::updateAuthSettingsForApplication(const ClientDetails &clientDetails, std::string_view performedBy, const ApplicationAuthSettings &tokenInfo)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    // tokensConfiguration already contains all properties via setters
    boost::json::value tokensConfig = tokenInfo.tokensConfiguration;

    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applicationsAuthSettings SET "
                                                       "tokensConfigJSON=:tokensConfigJSON, "
                                                       "sessionConfigJSON=:sessionConfigJSON WHERE f_appName=:appName;",
                                                       {{":appName", MAKE_VAR(STRING, tokenInfo.appName)},
                                                        {":tokensConfigJSON", MAKE_VAR(STRING, DataFormat::JSON::toString(tokensConfig))},
                                                        {":sessionConfigJSON", MAKE_VAR(STRING, DataFormat::JSON::toString(tokenInfo.sessionConfiguration))}});
    if (result)
    {
        _parent->logSecurityEventOnApplications(tokenInfo.appName, SecurityEventAction::UPDATE, "Updated JWT token config", performedBy, clientDetails);
    }
    return result;
}

ApplicationAuthSettings IdentityManager_DB::Applications_DB::getAuthSettingsFromApplication(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    ApplicationAuthSettings tokenInfo;
    tokenInfo.appName = appName;

    // Define las variables para capturar los valores de la base de datos.
    Abstract::STRING tokensConfigJSON, sessionConfigJSON;

    if (_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT tokensConfigJSON, sessionConfigJSON "
            "FROM iam.applicationsAuthSettings "
            "WHERE f_appName=:appName;",
            {{":appName", MAKE_VAR(STRING, appName)}},
            {&tokensConfigJSON, &sessionConfigJSON}))
    {
        tokenInfo.tokensConfiguration = DataFormat::JSON::parse(tokensConfigJSON.getValue().c_str());
        tokenInfo.sessionConfiguration = DataFormat::JSON::parse(sessionConfigJSON.getValue().c_str());
    }
    return tokenInfo;
}

bool IdentityManager_DB::Applications_DB::setWebLoginJWTSigningKeyForApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                                 std::string_view signingKey)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applicationsAuthSettings SET accessTokenSigningKey=:signingKey WHERE f_appName=:appName;",
                                               {{":appName", MAKE_VAR(STRING, appName)}, {":signingKey", MAKE_VAR(STRING, Core::Helpers::Encoders::encodeToBase64Obf(signingKey, 0x8A376C54D999F187))}});
}

std::string IdentityManager_DB::Applications_DB::getWebLoginJWTSigningKeyForApplication(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    Abstract::STRING signingKey;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT accessTokenSigningKey FROM iam.applicationsAuthSettings WHERE f_appName=:appName;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}},
                                                  {&signingKey}))
    {
        // SBO... -.- (protect your .db file)
        return Core::Helpers::Encoders::decodeFromBase64Obf(signingKey.getValue(), 0x8A376C54D999F187);
    }
    return "";
}

bool IdentityManager_DB::Applications_DB::setWebLoginJWTValidationKeyForApplication(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName,
                                                                                    std::string_view validationKey)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _parent->m_sqlConnector->qExecuteEx("UPDATE iam.applicationsAuthSettings SET accessTokenValidationKey=:validationKey WHERE f_appName=:appName;",
                                               {{":appName", MAKE_VAR(STRING, appName)}, {":validationKey", MAKE_VAR(STRING, Core::Helpers::Encoders::encodeToBase64Obf(validationKey, 0x8A376C54D999F187))}});
}

std::string IdentityManager_DB::Applications_DB::getWebLoginJWTValidationKeyForApplication(std::string_view appName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    Abstract::STRING validationKey;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT accessTokenValidationKey FROM iam.applicationsAuthSettings WHERE f_appName=:appName;",
                                                  {{":appName", MAKE_VAR(STRING, appName)}},
                                                  {&validationKey}))
    {
        return Core::Helpers::Encoders::decodeFromBase64Obf(validationKey.getValue(), 0x8A376C54D999F187);
    }
    return "";
}

std::string IdentityManager_DB::resolveApplicationURL(const std::string &url)
{
    // Reuse the web builder's substitution semantics; never rewrite the stored template.
    return PropertyTree::get<std::string>(boost::property_tree::ptree(url), "", Globals::getAppVars());
}
