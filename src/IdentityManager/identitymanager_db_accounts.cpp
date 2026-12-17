#include "IdentityManager/identitymanager.h"
#include <Mantids30/DataFormat/JSON/json_accessors.h>
#include <Mantids30/DataFormat/JSON/json_accessors_array.h>
#include "identitymanager_db.h"
#include "globals.h"
#include <Mantids30/DataFormat/JSON/json.h>

#include <Mantids30/DB/Common/transaction.h>
#include <Mantids30/DataFormat/JSON/datatables.h>
#include <Mantids30/Core/Helpers/random.h>

#include <boost/algorithm/string.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/json/value.hpp>
#include <boost/regex.hpp>
#include <regex>
#include <Mantids30/DataFormat/JSON/json.h>
#include <optional>

#include <Mantids30/Core/Memory/a_bool.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_int32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_uint32.h>
#include <Mantids30/Core/Memory/a_uint64.h>
#include <Mantids30/Core/Memory/a_var.h>

using namespace Mantids30;
using namespace Mantids30::Core::Memory;
using namespace Mantids30::DB::Common;

bool IdentityManager_DB::Accounts_DB::extendInactivity(std::string_view accountUUID, const time_t &validUntil)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    DB::Common::Transaction tg(*_parent->m_sqlConnector);

    if (!tg.isValid())
    {
        LOG_APP->log1(__func__, accountUUID, Runtime::Logs::LogLevel::ERR,
                      "Failed to begin the inactivity extension transaction.");
        return false;
    }

    // Step 1: Delete the existing record if it exists
    // Note: In SQLite, if accountUUID is not unique, this deletes ALL matching rows.
    // Ensure 'accountUUID' is unique or adjust logic if multiple rows per account are possible.
    bool success = _parent->m_sqlConnector->qExecuteEx(R"(DELETE FROM iam.inactivityExtensions WHERE `accountUUID` = :accountUUID;)", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}});

    if (!success)
    {
        // Rollback on failure and return false.
        LOG_APP->log1(__func__, accountUUID, Runtime::Logs::LogLevel::ERR,
                      "Failed to delete the previous inactivity extension; requesting transaction rollback.");
        return tg.finalize(false);
    }

    // Step 2: Insert the new record
    success = _parent->m_sqlConnector->qExecuteEx(
        R"(INSERT INTO iam.inactivityExtensions (`accountUUID`, `validUntil`)
              VALUES (:accountUUID, :validUntil);)",
        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":validUntil", MAKE_VAR(DATETIME, validUntil)}});

    if (!success)
    {
        // Rollback on failure and return false.
        LOG_APP->log1(__func__, accountUUID, Runtime::Logs::LogLevel::ERR,
                      "Failed to save the inactivity extension; requesting transaction rollback.");
        return tg.finalize(false);
    }

    // The transaction guard owns the single commit.
    const bool committed = tg.finalize();
    if (!committed)
    {
        LOG_APP->log1(__func__, accountUUID, Runtime::Logs::LogLevel::ERR,
                      "Failed to commit the inactivity extension transaction.");
    }
    return committed;
}

CreateAccountResult IdentityManager_DB::Accounts_DB::createAccount(time_t expirationDate, const AccountFlags &accountFlags, const ClientDetails &clientDetails, std::string_view performedBy,
                                                                   const std::map<std::string, ApplicationDef> &appDefs, const std::map<std::string, std::string> &detailFieldsValues,
                                                                   const std::map<uint32_t, Credential> &initialCredentials)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    DB::Common::Transaction tg(*_parent->m_sqlConnector);

    if (!tg.isValid())
    {
        return {};
    }

    std::string accountUUID = Core::Helpers::Random::createUUIDv4();

    bool r = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.accounts (`accountUUID`,`isAdmin`,`isEnabled`,`isBlocked`,`expiration`,`isAccountConfirmed`,`creator`) "
                                                 "VALUES(:accountUUID,:admin ,:enabled, :blocked ,:expiration ,:confirmed ,:creator);",
                                                 {{":accountUUID", MAKE_VAR(STRING, accountUUID)},
                                                  {":admin", MAKE_VAR(BOOL, accountFlags.admin)},
                                                  {":enabled", MAKE_VAR(BOOL, accountFlags.enabled)},
                                                  {":blocked", MAKE_VAR(BOOL, accountFlags.blocked)},
                                                  {":expiration", MAKE_VAR(DATETIME, expirationDate)},
                                                  {":confirmed", MAKE_VAR(BOOL, accountFlags.confirmed)},
                                                  {":creator", performedBy.empty() ? MAKE_NULL_VAR /* null */ : MAKE_VAR(STRING, performedBy)}});

    if (r)
    {
        // Now create the activation token...
        r = _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.accountsActivationToken (`f_accountUUID`,`confirmationToken`) "
                                                "VALUES(:accountUUID,:confirmationToken);",
                                                {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":confirmationToken", MAKE_VAR(STRING, _parent->authController->genRandomConfirmationToken())}});
    }

    // Insert application associations, roles, scopes, and admin status
    // Use the private _ methods from the DB classes to avoid double-locking
    // (createAccount already holds the lock)
    if (r && !appDefs.empty())
    {
        // Cast base pointers to DB-derived types to access private methods
        Applications_DB *appsDB = static_cast<Applications_DB *>(_parent->applications);
        ApplicationRoles_DB *rolesDB = static_cast<ApplicationRoles_DB *>(_parent->applicationRoles);
        ApplicationScopes_DB *scopesDB = static_cast<ApplicationScopes_DB *>(_parent->applicationScopes);

        for (const auto &appDef : appDefs)
        {
            // Add account to application using the private helper (no locking)
            r = appsDB->_addAccountToApplication(clientDetails, performedBy, appDef.first, accountUUID);
            if (!r)
            {
                break;
            }

            // Set as application admin if requested using the private helper (no locking)
            if (appDef.second.isAppAdmin)
            {
                r = appsDB->_setAccountAsApplicationAdmin(clientDetails, performedBy, appDef.first, accountUUID, true);
                if (!r)
                {
                    break;
                }
            }

            // Insert roles using the private helper (no locking)
            for (const auto &role : appDef.second.roles)
            {
                r = rolesDB->_addAccountToRole(clientDetails, performedBy, appDef.first, role, accountUUID);
                if (!r)
                {
                    break;
                }
            }

            // Insert scopes using the private helper (no locking)
            for (const auto &scopeId : appDef.second.scopes)
            {
                ApplicationScope applicationScope{appDef.first, scopeId};
                r = scopesDB->_addApplicationScopeToAccount(clientDetails, performedBy, applicationScope, accountUUID);
                if (!r)
                {
                    break;
                }
            }
        }
    }

    // Prepare the CreateAccountResult
    CreateAccountResult result;

    if (r)
    {
        _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::CREATE, "New account created", performedBy, clientDetails);
        result.success = true;
        result.accountUUID = accountUUID;

        // Use _updateAccountDetailFieldValues to insert detail field values
        result.detailResult = _updateAccountDetailFieldValues(clientDetails, performedBy, accountUUID, detailFieldsValues, true);

        // If _updateAccountDetailFieldValues failed, mark account creation as failed
        if (result.detailResult.status != UpdateAccountDetailFieldValuesResult::Status::SUCCESS)
        {
            r = false;
            result.success = false;
            result.accountUUID = "";
        }
    }

    // Initial passwords participate in the same transaction as profile uniqueness checks.
    for (const auto &[slotId, initialCredential] : initialCredentials)
    {
        if (!r)
        {
            break;
        }
        Credential credential = initialCredential;
        if (credential.slotDetails.passwordFunction == HashFunction::PIN)
        {
            credential.hash = PinCrypto::create(accountUUID, credential.pendingPIN, credential.slotDetails.pinMinimumLength(), credential.slotDetails.pinMaximumLength());
        }
        Abstract::UINT32 function;
        r = credential.slotDetails.passwordFunction.has_value() && !credential.hash.empty() &&
            _parent->m_sqlConnector->qSelectSingleRow("SELECT function FROM iam.authenticationSlots WHERE slotId=:slot;",
                {{":slot", MAKE_VAR(UINT32, slotId)}}, {&function}) &&
            function.getValue() == static_cast<uint32_t>(*credential.slotDetails.passwordFunction);
        if (r)
        {
            r = _parent->m_sqlConnector->qExecuteEx(
                "INSERT INTO iam.accountCredentials(f_AuthSlotId,f_accountUUID,hash,expiration,salt,mustChange) "
                "VALUES(:slot,:account,:hash,:expiration,:salt,:mustChange);",
                {{":slot", MAKE_VAR(UINT32, slotId)}, {":account", MAKE_VAR(STRING, accountUUID)},
                 {":hash", MAKE_VAR(STRING, credential.hash)}, {":expiration", MAKE_VAR(DATETIME, credential.expirationTimestamp)},
                 {":salt", MAKE_VAR(STRING, Core::Helpers::Encoders::toHex(credential.ssalt, 4))},
                 {":mustChange", MAKE_VAR(BOOL, credential.mustChange)}});
        }
        if (r)
        {
            _parent->logSecurityEventOnAccountCredentials(accountUUID, slotId, SecurityEventAction::CREATE,
                "Initial registration credential created", performedBy, clientDetails);
        }
    }

    if (r)
    {
        return tg.finalize(true) ? result : CreateAccountResult{false, "", {}};
    }
    else
    {
        tg.finalize(false);
        result.success = false;
        result.accountUUID = "";
        return result;
    }
}

std::optional<std::string> IdentityManager_DB::Accounts_DB::suggestAvailableFieldValue(std::string_view fieldName, std::string_view value)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    const auto fields = _listAccountDetailFields();
    const auto field = fields.find(std::string(fieldName));
    if (field == fields.end() || value.empty() || value.size() > 1024 ||
        field->second.fieldType == "IMAGE" || field->second.fieldType == "PASSWORD")
    {
        return std::nullopt;
    }
    for (unsigned attempt = 0; attempt < 10; ++attempt)
    {
        std::string candidate(value);
        const std::string suffix = Core::Helpers::Random::createUUIDv4().substr(0, 6);
        const auto at = candidate.find('@');
        candidate.insert(at == std::string::npos ? candidate.size() : at,
                         (at == std::string::npos ? "" : "+") + suffix);
        try
        {
            const std::string validator(field->second.getRegexpValidatorText());
            if (!validator.empty() && !boost::regex_search(candidate, boost::regex(validator)))
            {
                continue;
            }
        }
        catch (const boost::regex_error &)
        {
            return std::nullopt;
        }
        Abstract::INT32 count;
        if (_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT COUNT(*) FROM iam.accountDetailValues v JOIN iam.accountDetailFields f ON f.fieldName=v.f_fieldName "
            "WHERE v.value=:value AND (f.fieldName=:field OR (:login=1 AND f.isLoginIdentifier=1));",
            {{":value", MAKE_VAR(STRING, candidate)}, {":field", MAKE_VAR(STRING, fieldName)},
             {":login", MAKE_VAR(BOOL, field->second.isLoginIdentifier)}}, {&count}) && count.getValue() == 0)
        {
            return candidate;
        }
    }
    return std::nullopt;
}

/** @brief Atomically remove account details and retain the account and its relationships for history. */
bool IdentityManager_DB::Accounts_DB::removeAccount(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    Transaction transaction(*_parent->m_sqlConnector);

    if (!transaction.isValid() || accountUUID == "00000000-0000-4000-8000-000000000000" ||
        !_doesAccountExist(accountUUID) || !isThereAnotherAdmin(accountUUID))
    {
        return false;
    }

    // Keep credentials, application ownership, memberships and audit history intact.
    // Erasing values releases login identifiers and unique profile fields for reuse.
    if (!_parent->m_sqlConnector->qExecuteEx("UPDATE iam.accounts SET isDeleted=1 WHERE accountUUID=:accountUUID;",
            {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}) ||
        !_parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailValues WHERE f_accountUUID=:accountUUID;",
            {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}))
    {
        return transaction.finalize(false);
    }

    _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::DELETE, "Account removed", performedBy, clientDetails);
    return transaction.finalize();
}

/** @brief Treat retained deleted rows as absent from operational account lookups. */
bool IdentityManager_DB::Accounts_DB::doesAccountExist(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _doesAccountExist(accountUUID);
}

/** @brief Look up a nondeleted account without recursively acquiring the database lock. */
bool IdentityManager_DB::Accounts_DB::_doesAccountExist(std::string_view accountUUID)
{
    return _parent->m_sqlConnector->qSelectSingleRow(
        "SELECT accountUUID FROM iam.accounts WHERE accountUUID=:accountUUID AND isDeleted=0 LIMIT 1;",
        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {});
}

bool IdentityManager_DB::Accounts_DB::disableAccount(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, bool disabled)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _disableAccount(clientDetails, performedBy, accountUUID, disabled);
}

bool IdentityManager_DB::Accounts_DB::_disableAccount(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, bool disabled, bool protectLastAdmin)
{
    if (disabled && protectLastAdmin && !isThereAnotherAdmin(accountUUID))
    {
        return false;
    }

    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.accounts SET `isEnabled`=:enabled WHERE `accountUUID`=:accountUUID AND isDeleted=0;",
                                                      {{":enabled", MAKE_VAR(BOOL, !disabled)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}});
    if (result)
    {
        _parent->logSecurityEventOnAccounts(accountUUID,
                                            disabled ? SecurityEventAction::DISABLE : SecurityEventAction::ENABLE,
                                            disabled ? "Account disabled" : "Account enabled",
                                            performedBy,
                                            clientDetails);
    }
    return result;
}

std::string IdentityManager_DB::Accounts_DB::getAccountDisplayName(std::string_view accountUUID)
{
    std::string userDisplayFormat = Globals::pConfig.get<std::string>("UserInfo.DisplayFormat", "{{USERNAME}}");

    // Get account detail field values for template substitution
    std::map<std::string, AccountDetailFieldValue> detailFieldValues = getAccountDetailFieldValues(accountUUID, AccountDetailsToShow::IDENTITY);

    // Build a map of field name -> value for regex replacement
    std::map<std::string, std::string> fieldValuesMap;
    for (const auto &[fieldName, fieldValue] : detailFieldValues)
    {
        if (fieldValue.fieldType == "IMAGE")
        {
            continue; // Binary presentation data must never become a login display name.
        }
        if (fieldValue.value.has_value())
        {
            fieldValuesMap[fieldName] = fieldValue.value.value();
        }
        else
        {
            fieldValuesMap[fieldName] = "";
        }
    }

    // Format the display name by replacing {{tagName}} with random placeholders,
    // then resolve placeholders to actual values using boost::replace_all.
    // This prevents field values containing {{...}} from being processed as tags.
    static const std::regex tagRegex(R"(\{\{(\w+)\}\})");
    std::regex_iterator<std::string::const_iterator> iter(userDisplayFormat.begin(), userDisplayFormat.end(), tagRegex);
    std::regex_iterator<std::string::const_iterator> end;

    std::map<std::string, std::string> placeholderToValue;
    std::string result;
    std::string::size_type lastPos = 0;
    for (; iter != end; ++iter)
    {
        const auto &match = *iter;
        std::size_t matchPos = static_cast<std::size_t>(match[0].first - userDisplayFormat.begin());
        result.append(userDisplayFormat.substr(lastPos, matchPos - lastPos));
        std::string tagName = match[1].str();
        auto it = fieldValuesMap.find(tagName);
        if (it != fieldValuesMap.end())
        {
            std::string placeholder = *Core::Helpers::Random::createRandomString(16);
            placeholderToValue[placeholder] = it->second;
            result.append(placeholder);
        }
        else
        {
            result.append(match[0].str()); // Leave unchanged if not found
        }
        lastPos = static_cast<std::size_t>(match[0].second - userDisplayFormat.begin());
    }
    result.append(userDisplayFormat.substr(lastPos));

    // Resolve all placeholders with actual values
    for (const auto &[placeholder, value] : placeholderToValue)
    {
        boost::replace_all(result, placeholder, value);
    }

    return result;
}

bool IdentityManager_DB::Accounts_DB::confirmAccount(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, std::string_view confirmationToken)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING token;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `confirmationToken` FROM iam.accountsActivationToken WHERE `f_accountUUID`=:accountUUID LIMIT 1;",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                  {&token}))
    {
        if (!token.getValue().empty() && token.getValue() == confirmationToken)
        {
            bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.accounts SET `isAccountConfirmed`='1' WHERE `accountUUID`=:accountUUID AND isDeleted=0;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}});
            if (result)
            {
                _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::CONFIRM, "Account confirmed", performedBy, clientDetails);
            }
            return result;
        }
    }
    return false;
}

bool IdentityManager_DB::Accounts_DB::changeAccountExpiration(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, time_t expiration)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    bool result = _parent->m_sqlConnector->qExecuteEx("UPDATE iam.accounts SET `expiration`=:expiration WHERE `accountUUID`=:accountUUID AND isDeleted=0;",
                                                      {{":expiration", MAKE_VAR(DATETIME, expiration)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}});
    if (result)
    {
        _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::UPDATE, "Account expiration changed", performedBy, clientDetails);
    }
    return result;
}

/** @brief Deleted accounts expose safe default flags to authentication and session validation. */
AccountFlags IdentityManager_DB::Accounts_DB::getAccountFlags(std::string_view accountUUID)
{
    AccountFlags result;

    Abstract::BOOL enabled, confirmed, admin, blocked;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `isEnabled`,`isAccountConfirmed`,`isAdmin`,`isBlocked` FROM iam.accounts WHERE `accountUUID`=:accountUUID AND isDeleted=0 LIMIT 1;",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                  {&enabled, &confirmed, &admin, &blocked}))
    {
        result.enabled = enabled.getValue();
        result.confirmed = confirmed.getValue();
        result.admin = admin.getValue();
        result.blocked = blocked.getValue();
    }

    return result;
}

bool IdentityManager_DB::Accounts_DB::updateAccountApplicationRoles(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view appName, std::string_view accountUUID,
                                                                    const std::set<std::string> &roleSet)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    if (!_parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.applicationRolesAccounts WHERE "
                                             "`f_accountUUID`=:accountUUID AND `f_appName`=:appName;",
                                             {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)}}))
    {
        return false;
    }

    for (const std::string &role : roleSet)
    {
        if (!_parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.applicationRolesAccounts "
                                                 "(`f_roleName`,`f_accountUUID`,`f_appName`) "
                                                 "VALUES(:roleName,:accountUUID,:appName);",
                                                 {{":roleName", MAKE_VAR(STRING, role)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)}}))
        {
            return false;
        }
    }

    _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::UPDATE, "Application roles updated to account", performedBy, clientDetails);

    return true;
}

bool IdentityManager_DB::Accounts_DB::changeAccountFlags(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, const AccountFlags &accountFlags)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    if ((!accountFlags.confirmed || !accountFlags.enabled || !accountFlags.admin) && !isThereAnotherAdmin(accountUUID))
    {
        return false;
    }

    bool result = _parent->m_sqlConnector
                      ->qExecuteEx("UPDATE iam.accounts SET `isEnabled`=:enabled,`isAccountConfirmed`=:confirmed,`isAdmin`=:admin,`isBlocked`=:blocked WHERE `accountUUID`=:accountUUID AND isDeleted=0;",
                                   {{":enabled", MAKE_VAR(BOOL, accountFlags.enabled)},
                                    {":confirmed", MAKE_VAR(BOOL, accountFlags.confirmed)},
                                    {":admin", MAKE_VAR(BOOL, accountFlags.admin)},
                                    {":blocked", MAKE_VAR(BOOL, accountFlags.blocked)},
                                    {":accountUUID", MAKE_VAR(STRING, accountUUID)}});
    if (result)
    {
        _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::UPDATE, "Account flags changed", performedBy, clientDetails);
    }
    return result;
}

time_t IdentityManager_DB::Accounts_DB::getAccountExpirationTime(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::DATETIME expiration;
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `expiration` FROM iam.accounts WHERE `accountUUID`=:accountUUID AND isDeleted=0 LIMIT 1;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {&expiration}))
    {
        return expiration.getValue();
    }
    // If can't get this data, the account is expired:
    return 1;
}

time_t IdentityManager_DB::Accounts_DB::getAccountCreationTime(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::DATETIME creation;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `creation` FROM iam.accounts WHERE `accountUUID`=:accountUUID LIMIT 1;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {&creation}))
    {
        return creation.getValue(); // Asegúrate de convertir a `time_t` si es necesario
    }

    return std::numeric_limits<time_t>::max();
}

boost::json::value IdentityManager_DB::Accounts_DB::searchAccounts(const boost::json::value &dataTablesFilters)
{
    boost::json::object result{
        {"data", boost::json::array{}},
        // DataTables:
        {"draw", DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters,"draw")},
    };

    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    uint64_t offset = DataFormat::JSON::ASUINT64(dataTablesFilters, "start", 0);
    uint64_t limit = DataFormat::JSON::ASUINT64(dataTablesFilters, "length", 0);

    // Manejo de ordenamiento (order)
    std::string orderByStatement = DataFormat::JSON::DataTables::getOrderByStatement(dataTablesFilters);

    // Extract the search value from dataTablesFilters
    std::string searchValue (DataFormat::JSON::ASSTRING(DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters,"search"), "value", ""));
    std::string whereFilters;

    // This fixed predicate is shared by the dedicated unconfirmed-account queue.
    if (DataFormat::JSON::ASBOOL(dataTablesFilters, "unconfirmedOnly", false))
    {
        whereFilters = "iam.accounts.isAccountConfirmed=0";
    }

    // Build the SQL query with WHERE clause for DataTables search

    std::string sqlQueryStr = R"(
    SELECT
        iam.accounts.accountUUID as accountUUID,
        iam.accounts.creation as creation,
        iam.accounts.expiration as expiration,
        last_login_agg.lastLogin as lastLogin,
        iam.accountCredentials.lastChange as lastPasswordChange,
        iam.accounts.isAdmin as isAdmin,
        iam.accounts.isEnabled as isEnabled,
        iam.accounts.isBlocked as isBlocked,
        iam.accounts.isAccountConfirmed as isAccountConfirmed,
        iam.accounts.creator as creator,
        EXISTS(
            SELECT 1 FROM iam.accountCredentials ac
            WHERE ac.f_accountUUID = iam.accounts.accountUUID AND ac.isLocked = 1
        ) as hasBlockedCredential
    FROM iam.accounts
    LEFT JOIN (
        SELECT f_accountUUID, MAX(lastLogin) as lastLogin
        FROM logs.applicationAccess_accountLastLogin
        GROUP BY f_accountUUID
    ) last_login_agg
        ON last_login_agg.f_accountUUID = iam.accounts.accountUUID
    LEFT JOIN iam.accountCredentials
        ON iam.accountCredentials.f_accountUUID = iam.accounts.accountUUID
        AND iam.accountCredentials.f_AuthSlotId = 1
    WHERE accounts.accountUUID <> '00000000-0000-4000-8000-000000000000' AND accounts.isDeleted=0
    )";

    // Add WHERE clause for search term if provided
    // Search by accountUUID OR by any account detail field value
    if (!searchValue.empty())
    {
        searchValue = "%" + searchValue + "%";
        if (!whereFilters.empty())
        {
            whereFilters += " AND ";
        }
        whereFilters += "(iam.accounts.accountUUID LIKE :SEARCHWORDS OR EXISTS ("
                        "SELECT 1 FROM iam.accountDetailValues vadv "
                        "WHERE vadv.f_accountUUID = iam.accounts.accountUUID "
                        "AND vadv.value LIKE :SEARCHWORDS2))";
    }

    {
        Abstract::STRING accountUUID;
        Abstract::DATETIME creation, expiration, lastLogin, lastPasswordChange;
        Abstract::BOOL isAdmin, isEnabled, isBlocked, isAccountConfirmed;
        Abstract::STRING creator;
        Abstract::BOOL hasBlockedCredential;

        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelectWithFilters(
            sqlQueryStr,
            whereFilters,
            {{":SEARCHWORDS", MAKE_VAR(STRING, searchValue)}, {":SEARCHWORDS2", MAKE_VAR(STRING, searchValue)}},
            {&accountUUID, &creation, &expiration, &lastLogin, &lastPasswordChange, &isAdmin, &isEnabled, &isBlocked, &isAccountConfirmed, &creator, &hasBlockedCredential},
            orderByStatement, // Order by
            limit,            // LIMIT
            offset            // OFFSET
        );

        while (i && i->isSuccessful() && i->step())
        {
            boost::json::object rowData{
                {"isAdmin",              isAdmin.getValue()},
                {"isEnabled",            isEnabled.getValue()},
                {"isBlocked",            isBlocked.getValue()},
                {"isAccountConfirmed",   isAccountConfirmed.getValue()},
                {"creator",              creator.getValue()},
                {"hasBlockedCredential", hasBlockedCredential.getValue()},
            };
            boost::json::object row{
                {"accountUUID",         accountUUID.getValue()},
                {"creation",            creation.getValue()},
                {"expiration",          expiration.getValue()},
                {"lastLogin",           lastLogin.getValue()},
                {"lastPasswordChange",  lastPasswordChange.getValue()},
                {"applications",        boost::json::array{}},
                {"DT_RowData",          rowData},
            };

            result["data"].as_array().push_back(row);
        }

        if (i)
        {
            result["recordsTotal"] = i->getTotalRecordsCount();
            result["recordsFiltered"] = i->getFilteredRecordsCount();
        }
    }

    // Now fill applications for each account (after the query scope ended to avoid DB blocking)
    // Iterate the non-const array so we can mutate each row (ASARRAY_OR_EMPTY returns a const array).
    for (boost::json::value &row : result["data"].as_array())
    {
        std::string_view accountUUID = DataFormat::JSON::ASSTRING(row,"accountUUID","");
        boost::json::object &rowObj = row.as_object();
        boost::json::array appsArray{};
        for (const std::string &appName : _parent->applications->listAccountApplications(accountUUID))
        {
            boost::json::object appObj{
                {"name",       appName},
                {"isAppAdmin", _parent->applications->isApplicationAdmin(appName, accountUUID)},
                {"lastLogin",  boost::json::value{}},
            };
            // Get last login per app from logs.applicationAccess_accountLastLogin
            {
                Abstract::DATETIME appLastLogin;
                if (_parent->m_sqlConnector->qSelectSingleRow("SELECT lastLogin FROM logs.applicationAccess_accountLastLogin WHERE f_accountUUID=:accountUUID AND f_appName=:appName;",
                                                              {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)}},
                                                              {&appLastLogin}))
                {
                    appObj["lastLogin"] = appLastLogin.toJSON();
                }
            }
            appsArray.emplace_back(appObj);
        }
        rowObj["displayName"] = getAccountDisplayName(accountUUID);
        rowObj["applications"] = appsArray;
        // DT_RowData is a boost::json::object, so access it via as_object()
        boost::json::object &rowData = rowObj["DT_RowData"].as_object();
        rowData["isInactive"] = _parent->authController->isAccountInactive(_parent->authController->getAccountLastAccess(accountUUID), rowData["isAdmin"].as_bool());
    }

    return result;
}

std::set<std::string> IdentityManager_DB::Accounts_DB::listAccounts()
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING accountUUID;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `accountUUID` FROM iam.accounts WHERE isDeleted=0;", {}, {&accountUUID});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(accountUUID.getValue());
    }

    return result;
}

std::set<std::string> IdentityManager_DB::Accounts_DB::listAdminAccounts()
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING accountUUID;
    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT `accountUUID` FROM iam.accounts WHERE `isAdmin`=:admin AND isDeleted=0;", {{":admin", MAKE_VAR(BOOL, true)}}, {&accountUUID});
    while (i && i->isSuccessful() && i->step())
    {
        result.insert(accountUUID.getValue());
    }

    return result;
}

std::set<ApplicationRole> IdentityManager_DB::Accounts_DB::getAccountApplicationRoles(std::string_view appName, std::string_view accountUUID, bool lock)
{
    std::set<ApplicationRole> result;
    if (lock)
    {
        _parent->m_mutex.lock_shared();
    }

    {
        Abstract::STRING role;
        Abstract::STRING roleDescription;
        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT ar.f_roleName, r.roleDescription FROM iam.applicationRolesAccounts ar LEFT JOIN iam.applicationRoles r ON "
                                                                    "ar.f_roleName = r.roleName AND ar.f_appName = r.f_appName "
                                                                    "JOIN iam.accounts a ON a.accountUUID=ar.f_accountUUID AND a.isDeleted=0 "
                                                                    "WHERE ar.f_accountUUID=:accountUUID AND ar.f_appName = :appName;",
                                                                    {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)}},
                                                                    {&role, &roleDescription});
        while (i && i->isSuccessful() && i->step())
        {
            ApplicationRole appRole;
            appRole.id = role.getValue();
            appRole.appName = appName;
            appRole.description = roleDescription.getValue();
            result.insert(appRole);
        }
    }

    if (lock)
    {
        _parent->m_mutex.unlock_shared();
    }

    return result;
}

bool IdentityManager_DB::Accounts_DB::hasValidAdminAccount()
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    return _parent->m_sqlConnector->qSelectSingleRow("SELECT `isAdmin` FROM iam.accounts WHERE `isAdmin`=:admin AND isDeleted=0 LIMIT 1;", {{":admin", MAKE_VAR(BOOL, true)}}, {});
}

bool IdentityManager_DB::Accounts_DB::isThereAnotherAdmin(std::string_view accountUUID)
{
    // Check if there is any admin acount beside this "to be deleted" account...
    return _parent->m_sqlConnector
        ->qSelectSingleRow("SELECT `isEnabled` FROM iam.accounts WHERE `accountUUID`!=:accountUUID and "
                           "`isAdmin`=:admin and `isEnabled`=:enabled and `isAccountConfirmed`=:confirmed AND isDeleted=0 LIMIT 1;",
                           {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":admin", MAKE_VAR(BOOL, true)}, {":enabled", MAKE_VAR(BOOL, true)}, {":confirmed", MAKE_VAR(BOOL, true)}},
                           {});
}

int32_t IdentityManager_DB::Accounts_DB::getAccountBlockTokenNoRenew(std::string_view accountUUID, std::string &token)
{
    AuthenticationPolicy authenticationPolicy = _parent->authController->getGlobalAuthenticationPolicy();
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING blockToken;
    Abstract::DATETIME lastAccess;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `blockToken`,`lastAccess` FROM iam.accountsBlockToken WHERE `f_accountUUID`=:accountUUID;",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                  {&blockToken, &lastAccess}))
    {
        if (lastAccess.getValue() + authenticationPolicy.blockTokenTimeout > time(nullptr))
        {
            token = blockToken.getValue();
            return 0;
        }
        return -1;
    }
    return -2;
}

void IdentityManager_DB::Accounts_DB::removeBlockToken(std::string_view accountUUID)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountsBlockToken WHERE `f_accountUUID`=:accountUUID;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}});
}

void IdentityManager_DB::Accounts_DB::updateOrCreateBlockToken(std::string_view accountUUID)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    if (!_parent->m_sqlConnector->qExecuteEx("UPDATE iam.accountsBlockToken SET `lastAccess`=CURRENT_TIMESTAMP WHERE `f_accountUUID`=:accountUUID;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}))
    {
        _parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.accountsBlockToken (`f_accountUUID`,`blockToken`) VALUES(:account,:blockToken);",
                                            {{":account", MAKE_VAR(STRING, accountUUID)}, {":blockToken", MAKE_VAR(STRING, _parent->authController->genRandomConfirmationToken())}});
    }
}

std::string IdentityManager_DB::Accounts_DB::getAccountBlockToken(std::string_view accountUUID)
{
    std::string token;
    int32_t i = getAccountBlockTokenNoRenew(accountUUID, token);
    if (i == 0)
    {
        // Update the registry last access here...
        updateOrCreateBlockToken(accountUUID);
        return token;
    }
    else if (i == -1)
    {
        // Expired, remove the previous one create a new one...
        removeBlockToken(accountUUID);
        updateOrCreateBlockToken(accountUUID);
    }
    else if (i == -2)
    {
        // No registry... Create a new one...
        updateOrCreateBlockToken(accountUUID);
    }
    i = getAccountBlockTokenNoRenew(accountUUID, token);
    if (i == 0)
    {
        return token;
    }

    return "";
}

bool IdentityManager_DB::Accounts_DB::blockAccountUsingToken(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, std::string_view blockToken)
{
    std::string dbBlockToken;
    if (getAccountBlockTokenNoRenew(accountUUID, dbBlockToken) == 0)
    {
        if (dbBlockToken == blockToken)
        {
            // everything in place to block this account:
            bool result = disableAccount(clientDetails, performedBy, accountUUID);
            if (result)
            {
                _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::LOCK, "Account blocked via token", performedBy, clientDetails);
            }
            return result;
        }
    }
    return false;
}

std::optional<std::string> IdentityManager_DB::Accounts_DB::getAccountUUIDByAccountName(std::string_view accountName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Finds the accountUUID for a given accountName by looking up the first
    // login-identifier field (isLoginIdentifier=TRUE) in accountDetailFields
    // and matching its value in accountDetailValues.
    Abstract::STRING accountUUID;
    Abstract::STRING attributes;

    bool result = _parent->m_sqlConnector->qSelectSingleRow(
        R"(
            SELECT vadv.f_accountUUID, vadf.jsonExtendedAttribs
            FROM iam.accountDetailValues vadv
            INNER JOIN iam.accountDetailFields vadf ON vadf.fieldName = vadv.f_fieldName
            INNER JOIN iam.accounts a ON a.accountUUID = vadv.f_accountUUID AND a.isDeleted=0
            WHERE vadf.isLoginIdentifier = 1 AND vadf.fieldType != 'IMAGE'
              AND vadv.value = :accountName
            LIMIT 1
        )",
        {{":accountName", MAKE_VAR(STRING, accountName)}},
        {&accountUUID, &attributes});

    if (result)
    {
        std::string uuid = accountUUID.getValue();
        AccountDetailField field;
        field.isLoginIdentifier = true;
        // Another login field's broader pattern must not authorize an invalid stored value.
        if (!uuid.empty() && (attributes.getValue().empty() || DataFormat::JSON::parse(attributes.getValue(), field.extendedAttributes)) &&
            field.acceptsLoginIdentifier(accountName))
        {
            return uuid;
        }
    }

    return std::nullopt;
}

std::set<std::string> IdentityManager_DB::Accounts_DB::getAccountNamesByAccountUUID(std::string_view accountUUID)
{
    std::set<std::string> result;
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Query all login-identifier field values for the given accountUUID
    Abstract::STRING value;
    std::shared_ptr<Query> q = _parent->m_sqlConnector->qSelect(
        R"(
            SELECT vadv.value
            FROM iam.accountDetailValues vadv
            INNER JOIN iam.accountDetailFields vadf ON vadf.fieldName = vadv.f_fieldName
            INNER JOIN iam.accounts a ON a.accountUUID = vadv.f_accountUUID AND a.isDeleted=0
            WHERE vadf.isLoginIdentifier = 1 AND vadf.fieldType != 'IMAGE'
              AND vadv.f_accountUUID = :accountUUID
        )",
        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
        {&value});

    while (q && q->isSuccessful() && q->step())
    {
        result.insert(value.getValue());
    }

    return result;
}
