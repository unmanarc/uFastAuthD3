#include "IdentityManager/identitymanager.h"
#include "identitymanager_db.h"
#include "accountimage.h"
#include <Mantids30/DataFormat/JSON/json.h>

#include <Mantids30/DB/Common/transaction.h>
#include <Mantids30/DataFormat/JSON/datatables.h>
#include <Mantids30/Core/Helpers/random.h>

#include <boost/algorithm/string/join.hpp>
#include <boost/algorithm/string/trim.hpp>
#include <boost/regex.hpp>
#include <Mantids30/DataFormat/JSON/json.h>
#include <optional>
#include <regex>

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

namespace
{
/** @brief Require a nonempty, trimmed group name without ASCII control characters. */
bool validFieldGroupName(std::string_view name)
{
    static const boost::regex pattern("[^\\x00-\\x1f\\x7f]+");
    const std::string text(name);
    return !text.empty() && text.size() <= 256 && boost::algorithm::trim_copy(text) == text && boost::regex_match(text, pattern);
}
}

/** @brief Read all field groups in their configured display order, including empty groups. */
std::optional<std::vector<AccountDetailFieldGroup>> IdentityManager_DB::Accounts_DB::listAccountDetailFieldGroups()
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    std::vector<AccountDetailFieldGroup> groups;
    Abstract::STRING name;
    Abstract::INT32 priority, fieldCount;
    auto query = _parent->m_sqlConnector->qSelect(
        "SELECT groups.groupName, groups.orderPriority, (SELECT COUNT(*) FROM iam.accountDetailFields fields WHERE fields.f_groupName=groups.groupName) "
        "FROM iam.accountDetailFieldGroups groups ORDER BY groups.orderPriority, groups.groupName;", {}, {&name, &priority, &fieldCount});
    if (query && query->isSuccessful())
    {
        while (query->step())
        {
            groups.push_back({name.getValue(), priority.getValue(), fieldCount.getValue()});
        }
    }
    if (!query || !query->isSuccessful())
    {
        return std::nullopt;
    }
    return groups;
}

/** @brief Append a named group after the existing groups. */
bool IdentityManager_DB::Accounts_DB::createAccountDetailFieldGroup(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view groupName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    if (!validFieldGroupName(groupName) || !_parent->m_sqlConnector->qExecuteEx(
            "INSERT INTO iam.accountDetailFieldGroups(groupName, orderPriority) "
            "SELECT :name, COALESCE(MAX(orderPriority), -1) + 1 FROM iam.accountDetailFieldGroups;",
            {{":name", MAKE_VAR(STRING, groupName)}}))
    {
        return false;
    }
    _parent->logSecurityEventOnAccountDetailFields(groupName, SecurityEventAction::CREATE, "Account field group created", performedBy, clientDetails);
    return true;
}

/** @brief Rename a group or delete an empty group; populated groups remain protected by the foreign key. */
bool IdentityManager_DB::Accounts_DB::changeAccountDetailFieldGroup(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                   std::string_view groupName, std::string_view newName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    if (!validFieldGroupName(groupName) || (!newName.empty() && !validFieldGroupName(newName)))
    {
        return false;
    }
    Transaction transaction(*_parent->m_sqlConnector);
    Abstract::STRING existing;
    if (!transaction.isValid() || !_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT groupName FROM iam.accountDetailFieldGroups WHERE groupName=:name;", {{":name", MAKE_VAR(STRING, groupName)}}, {&existing}))
    {
        return transaction.finalize(false);
    }
    const bool changed = newName.empty()
        ? _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailFieldGroups WHERE groupName=:name;", {{":name", MAKE_VAR(STRING, groupName)}})
        : _parent->m_sqlConnector->qExecuteEx("UPDATE iam.accountDetailFieldGroups SET groupName=:newName WHERE groupName=:name;",
            {{":name", MAKE_VAR(STRING, groupName)}, {":newName", MAKE_VAR(STRING, newName)}});
    if (!changed)
    {
        return transaction.finalize(false);
    }
    _parent->logSecurityEventOnAccountDetailFields(groupName, newName.empty() ? SecurityEventAction::DELETE : SecurityEventAction::UPDATE,
        newName.empty() ? "Empty account field group removed" : "Account field group renamed to " + std::string(newName), performedBy, clientDetails);
    return transaction.finalize();
}

/** @brief Swap adjacent groups atomically while leaving each field's own order unchanged. */
bool IdentityManager_DB::Accounts_DB::moveAccountDetailFieldGroup(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                 std::string_view groupName, bool moveUp)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    Transaction transaction(*_parent->m_sqlConnector);
    Abstract::INT32 currentPriority, targetPriority;
    Abstract::STRING targetName;
    if (!transaction.isValid() || !_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT orderPriority FROM iam.accountDetailFieldGroups WHERE groupName=:name;",
            {{":name", MAKE_VAR(STRING, groupName)}}, {&currentPriority}))
    {
        return transaction.finalize(false);
    }
    // Names provide a deterministic tie-breaker even if priorities were edited directly in SQL.
    const std::string targetQuery = moveUp
        ? "SELECT groupName, orderPriority FROM iam.accountDetailFieldGroups WHERE (orderPriority, groupName) < (:priority, :name) ORDER BY orderPriority DESC, groupName DESC LIMIT 1;"
        : "SELECT groupName, orderPriority FROM iam.accountDetailFieldGroups WHERE (orderPriority, groupName) > (:priority, :name) ORDER BY orderPriority, groupName LIMIT 1;";
    auto target = _parent->m_sqlConnector->qSelect(targetQuery,
        {{":priority", MAKE_VAR(INT32, currentPriority.getValue())}, {":name", MAKE_VAR(STRING, groupName)}}, {&targetName, &targetPriority});
    if (!target || !target->isSuccessful())
    {
        target.reset();
        return transaction.finalize(false);
    }
    if (!target->step())
    {
        const bool successful = target->isSuccessful();
        target.reset();
        return transaction.finalize(successful);
    }
    target.reset();
    if (!_parent->m_sqlConnector->qExecuteEx(
            "UPDATE iam.accountDetailFieldGroups SET orderPriority = CASE WHEN groupName=:name THEN :targetPriority ELSE :currentPriority END "
            "WHERE groupName IN (:name, :targetName);",
            {{":name", MAKE_VAR(STRING, groupName)}, {":targetName", MAKE_VAR(STRING, targetName.getValue())},
             {":targetPriority", MAKE_VAR(INT32, targetPriority.getValue())}, {":currentPriority", MAKE_VAR(INT32, currentPriority.getValue())}}))
    {
        return transaction.finalize(false);
    }
    _parent->logSecurityEventOnAccountDetailFields(groupName, SecurityEventAction::UPDATE,
        moveUp ? "Account field group moved up" : "Account field group moved down", performedBy, clientDetails);
    return transaction.finalize();
}

/** @brief Require a nonempty assignment referencing an existing group. */
bool IdentityManager_DB::Accounts_DB::_isValidAccountDetailFieldGroup(std::string_view groupName)
{
    if (groupName.empty())
    {
        return false;
    }
    Abstract::STRING existing;
    return _parent->m_sqlConnector->qSelectSingleRow("SELECT groupName FROM iam.accountDetailFieldGroups WHERE groupName=:name;",
        {{":name", MAKE_VAR(STRING, groupName)}}, {&existing});
}

std::optional<AccountDetails> IdentityManager_DB::Accounts_DB::getAccountDetails(std::string_view accountUUID, const AccountDetailsToShow &detailsToShow)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Definir las variables para capturar los valores de la base de datos
    Abstract::STRING creator;
    Abstract::BOOL isAdmin, isEnabled, isAccountConfirmed;
    Abstract::DATETIME creation, expiration;

    std::map<std::string, AccountDetailField> allFields = listAccountDetailFields();
    AccountDetails details;

    {
        if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `isAdmin`,`creation`, `creator`, `expiration`, `isEnabled`, `isAccountConfirmed` "
                                                      "FROM iam.accounts WHERE `accountUUID`=:accountUUID AND isDeleted=0 LIMIT 1;",
                                                      {{":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                                                      {&isAdmin, &creation, &creator, &expiration, &isEnabled, &isAccountConfirmed}))
        {
            details.accountUUID = accountUUID;
            details.creator = creator.getValue();
            details.accountFlags.admin = isAdmin.getValue();
            details.accountFlags.enabled = isEnabled.getValue();
            details.accountFlags.confirmed = isAccountConfirmed.getValue();
            details.expirationDate = expiration.getValue();
            details.creationDate = creation.getValue();
            details.expired = std::time(nullptr) > details.expirationDate;
        }
        else
        {
            return std::nullopt;
        }
    }

    details.fields = getAccountDetailFieldValues(accountUUID, detailsToShow);

    return details;
}

/** @brief List field definitions with the visibility and security attributes needed by the directory. */
boost::json::value IdentityManager_DB::Accounts_DB::searchFields(const boost::json::value &dataTablesFilters)
{
    boost::json::object result{
        {"data", boost::json::array{}},
    };
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Return all account detail fields without pagination or search filtering
    std::string sqlQueryStr = R"(
    SELECT
        fieldName,
        fieldDescription,
        fieldType,
        isOptionalField,
        isUnique,
        isLoginIdentifier,
        jsonExtendedAttribs,
        fields.orderPriority,
        COALESCE(fields.f_groupName, ''),
        COALESCE(groups.orderPriority, 2147483647)
    FROM iam.accountDetailFields fields
    LEFT JOIN iam.accountDetailFieldGroups groups ON groups.groupName = fields.f_groupName
    ORDER BY fields.orderPriority ASC
    )";

    {
        Abstract::INT32 orderPriority, groupOrderPriority;
        Abstract::STRING groupName;
        Abstract::STRING fieldName, fieldDescription, fieldType, jsonExtendedAttribsText;
        Abstract::BOOL isOptionalField, isUnique, isLoginIdentifier;
        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect(sqlQueryStr, {}, {&fieldName, &fieldDescription, &fieldType, &isOptionalField, &isUnique, &isLoginIdentifier, &jsonExtendedAttribsText, &orderPriority, &groupName, &groupOrderPriority});

        if (i && i->isSuccessful())
        {
            while (i->step())
            {
                // Return the same optional attribute structure as the individual field endpoint.
                boost::json::value extendedAttributes;
                if (!jsonExtendedAttribsText.isNull())
                {
                    DataFormat::JSON::parse(jsonExtendedAttribsText.getValue(), extendedAttributes);
                }
                boost::json::object row{
                    {"fieldName",         fieldName.toJSON()},
                    {"fieldDescription",  fieldDescription.toJSON()},
                    {"fieldType",         fieldType.toJSON()},
                    {"isOptionalField",   isOptionalField.getValue()},
                    {"isUnique",          isUnique.getValue()},
                    {"isLoginIdentifier", isLoginIdentifier.getValue()},
                    {"extendedAttributes", extendedAttributes},
                    {"orderPriority",     orderPriority.getValue()},
                    {"groupName", groupName.getValue()},
                    {"groupOrderPriority", groupOrderPriority.getValue()},
                };

                result["data"].as_array().push_back(row);
            }
        }
    }

    return result;
}

bool IdentityManager_DB::Accounts_DB::createAccountDetailField(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view fieldName, const AccountDetailField &details)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Invalid condition.
    if ((details.isLoginIdentifier && !details.isUnique) || !AccountImage::validDefinition(details) || !_isValidAccountDetailFieldGroup(details.groupName))
    {
        return false;
    }

    // Get the MAX orderPriority from the database, or 0 if no fields exist
    int32_t maxOrderPriority = 0;
    {
        Abstract::INT32 maxPriority;
        if (_parent->m_sqlConnector->qSelectSingleRow("SELECT MAX(orderPriority) FROM iam.accountDetailFields WHERE f_groupName=:group;", {{":group", MAKE_VAR(STRING, details.groupName)}}, {&maxPriority}))
        {
            if (!maxPriority.isNull())
            {
                maxOrderPriority = maxPriority.getValue() + 1;
            }
        }
    }

    if (_parent->m_sqlConnector
            ->qExecuteEx("INSERT INTO iam.accountDetailFields (`fieldName`, `fieldDescription`, `fieldType`, `isOptionalField`, `isUnique`,`isLoginIdentifier`, `jsonExtendedAttribs`, `orderPriority`, `f_groupName`)"
                         " VALUES (:fieldName, :fieldDescription, :fieldType, :isOptionalField, :isUnique, :isLoginIdentifier, :jsonExtendedAttribs, :orderPriority, :groupName);",
                         {{":fieldName", MAKE_VAR(STRING, fieldName)},
                          {":fieldDescription", MAKE_VAR(STRING, details.description)},
                          {":fieldType", MAKE_VAR(STRING, details.fieldType)},
                          {":isOptionalField", MAKE_VAR(BOOL, details.isOptionalField)},
                          {":isUnique", MAKE_VAR(BOOL, details.isUnique)},
                          {":isLoginIdentifier", MAKE_VAR(BOOL, details.isLoginIdentifier)},
                          {":jsonExtendedAttribs", MAKE_VAR(STRING, DataFormat::JSON::toString(details.extendedAttributes))},
                          {":orderPriority", MAKE_VAR(INT32, maxOrderPriority)}, {":groupName", MAKE_VAR(STRING, details.groupName)}}))
    {
        _parent->logSecurityEventOnAccountDetailFields(fieldName, SecurityEventAction::CREATE, "Account detail field created", performedBy, clientDetails);
        return true;
    }

    return false;
}

/** @brief Move a field up within its assigned group. */
bool IdentityManager_DB::Accounts_DB::moveAccountDetailFieldUp(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view fieldName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _moveAccountDetailField(clientDetails, performedBy, fieldName, true);
}

/** @brief Move a field down within its assigned group. */
bool IdentityManager_DB::Accounts_DB::moveAccountDetailFieldDown(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view fieldName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _moveAccountDetailField(clientDetails, performedBy, fieldName, false);
}

/** @brief Swap adjacent fields in one group without modifying fields in any other group. */
bool IdentityManager_DB::Accounts_DB::_moveAccountDetailField(const ClientDetails &clientDetails, std::string_view performedBy,
                                                             std::string_view fieldName, bool moveUp)
{
    Transaction transaction(*_parent->m_sqlConnector);
    Abstract::INT32 priority, targetPriority;
    Abstract::STRING groupName, targetName;
    if (!transaction.isValid() || !_parent->m_sqlConnector->qSelectSingleRow(
            "SELECT orderPriority, f_groupName FROM iam.accountDetailFields WHERE fieldName=:name;",
            {{":name", MAKE_VAR(STRING, fieldName)}}, {&priority, &groupName}))
    {
        return transaction.finalize(false);
    }
    const std::string query = moveUp
        ? "SELECT fieldName, orderPriority FROM iam.accountDetailFields WHERE f_groupName=:group AND (orderPriority,fieldName)<(:priority,:name) ORDER BY orderPriority DESC,fieldName DESC LIMIT 1;"
        : "SELECT fieldName, orderPriority FROM iam.accountDetailFields WHERE f_groupName=:group AND (orderPriority,fieldName)>(:priority,:name) ORDER BY orderPriority,fieldName LIMIT 1;";
    auto target = _parent->m_sqlConnector->qSelect(query,
        {{":group", MAKE_VAR(STRING, groupName.getValue())}, {":priority", MAKE_VAR(INT32, priority.getValue())}, {":name", MAKE_VAR(STRING, fieldName)}},
        {&targetName, &targetPriority});
    if (!target || !target->isSuccessful())
    {
        target.reset();
        return transaction.finalize(false);
    }
    if (!target->step())
    {
        const bool successful = target->isSuccessful();
        target.reset();
        return transaction.finalize(successful);
    }
    target.reset();
    if (!_parent->m_sqlConnector->qExecuteEx(
            "UPDATE iam.accountDetailFields SET orderPriority=CASE WHEN fieldName=:name THEN :targetPriority ELSE :priority END "
            "WHERE fieldName IN (:name,:targetName) AND f_groupName=:group;",
            {{":name", MAKE_VAR(STRING, fieldName)}, {":targetName", MAKE_VAR(STRING, targetName.getValue())},
             {":priority", MAKE_VAR(INT32, priority.getValue())}, {":targetPriority", MAKE_VAR(INT32, targetPriority.getValue())},
             {":group", MAKE_VAR(STRING, groupName.getValue())}}))
    {
        return transaction.finalize(false);
    }
    _parent->logSecurityEventOnAccountDetailFields(fieldName, SecurityEventAction::UPDATE,
        moveUp ? "Account field moved up within its group" : "Account field moved down within its group", performedBy, clientDetails);
    return transaction.finalize();
}

IdentityManager::Accounts::UpdateAccountDetailFieldResult IdentityManager_DB::Accounts_DB::updateAccountDetailField(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                                                                    std::string_view fieldName, const AccountDetailField &details)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    if (!_isValidAccountDetailFieldGroup(details.groupName))
    {
        return UpdateAccountDetailFieldResult::INVALID_GROUP;
    }

    // Invalid condition.
    if ((details.isLoginIdentifier && !details.isUnique) || !AccountImage::validDefinition(details))
    {
        return UpdateAccountDetailFieldResult::FIELD_NOT_FOUND;
    }

    // Step 1: Check if the field exists and retrieve its current isLoginIdentifier and isUnique values.
    Abstract::BOOL currentIsLoginIdentifier;
    Abstract::BOOL currentIsUnique;
    bool fieldExists = _parent->m_sqlConnector->qSelectSingleRow("SELECT `isLoginIdentifier`, `isUnique` FROM iam.accountDetailFields WHERE `fieldName` = :fieldName;",
                                                                 {{":fieldName", MAKE_VAR(STRING, fieldName)}},
                                                                 {&currentIsLoginIdentifier, &currentIsUnique});

    if (!fieldExists)
    {
        return UpdateAccountDetailFieldResult::FIELD_NOT_FOUND;
    }

    // Step 2: If this field is currently a login identifier and the update tries to disable it,
    // check if it's the last one.
    if (currentIsLoginIdentifier.getValue() && !details.isLoginIdentifier)
    {
        Abstract::INT32 loginIdentifierCount;
        if (_parent->m_sqlConnector->qSelectSingleRow("SELECT COUNT(*) FROM iam.accountDetailFields WHERE `isLoginIdentifier` = 1;", {}, {&loginIdentifierCount}))
        {
            if (loginIdentifierCount.getValue() <= 1)
            {
                // This is the last login identifier, cannot disable it.
                return UpdateAccountDetailFieldResult::LAST_LOGIN_IDENTIFIER;
            }
        }
    }

    // Step 2b: If isUnique is being enabled (and was previously disabled), check for duplicate values.
    if (details.isUnique && !currentIsUnique.getValue())
    {
        // isUnique is being enabled on a field that was not unique. Check for duplicates.
        Abstract::INT32 duplicateCount;
        if (_parent->m_sqlConnector->qSelectSingleRow(
                R"(SELECT COUNT(*) FROM (
                   SELECT value FROM iam.accountDetailValues
                   WHERE f_fieldName = :fieldName
                   AND value IS NOT NULL
                   GROUP BY value
                   HAVING COUNT(*) > 1
                   LIMIT 1))",
                {{":fieldName", MAKE_VAR(STRING, fieldName)}},
                {&duplicateCount}))
        {
            if (duplicateCount.getValue() > 0)
            {
                // Duplicate values exist, cannot enable isUnique.
                return UpdateAccountDetailFieldResult::DUPLICATE_VALUES_FOR_UNIQUE_FIELD;
            }
        }
    }

    // Step 2c: If isLoginIdentifier is being enabled (and was previously disabled), check for value
    // conflicts across all login-identifier fields (existing ones plus this new one).
    if (!currentIsLoginIdentifier.getValue() && details.isLoginIdentifier)
    {
        // Collect all current login identifier field names.
        std::vector<std::string> loginIdentifierFields;
        {
            Abstract::STRING liFieldName;
            std::shared_ptr<Query> liQuery = _parent->m_sqlConnector->qSelect("SELECT `fieldName` FROM iam.accountDetailFields WHERE `isLoginIdentifier` = 1;", {}, {&liFieldName});
            if (liQuery && liQuery->isSuccessful())
            {
                while (liQuery->step())
                {
                    loginIdentifierFields.push_back(liFieldName.getValue());
                }
            }
        }

        // Add the new field to the list.
        loginIdentifierFields.push_back(std::string(fieldName));

        // Build a dynamic SQL query that checks for duplicate values across all these fields.
        if (!loginIdentifierFields.empty())
        {
            // Build the IN clause placeholders and parameters.
            std::vector<std::string> placeholders;
            std::map<std::string, std::shared_ptr<Mantids30::Core::Memory::Abstract::Var>> params;
            for (size_t i = 0; i < loginIdentifierFields.size(); ++i)
            {
                std::string placeholder = ":field" + std::to_string(i);
                placeholders.push_back(placeholder);
                params[placeholder] = MAKE_VAR(STRING, loginIdentifierFields[i]);
            }

            // The query checks if any non-null value exists in more than one account
            // across all login-identifier fields (including the one being enabled).
            std::string sqlQuery = "SELECT COUNT(*) FROM ("
                                   "  SELECT value FROM iam.accountDetailValues"
                                   "  WHERE f_fieldName IN ("
                                   + boost::algorithm::join(placeholders, ", ")
                                   + ")"
                                     "    AND value IS NOT NULL"
                                     "    AND value != ''"
                                     "  GROUP BY value"
                                     "  HAVING COUNT(DISTINCT f_accountUUID) > 1"
                                     "  LIMIT 1"
                                     ") AS duplicates";

            Abstract::INT32 conflictCount;
            if (_parent->m_sqlConnector->qSelectSingleRow(sqlQuery, params, {&conflictCount}))
            {
                if (conflictCount.getValue() > 0)
                {
                    // Duplicate values found across login-identifier fields.
                    return UpdateAccountDetailFieldResult::LOGIN_IDENTIFIER_VALUE_CONFLICT;
                }
            }
        }
    }

    // Step 3: Update the field.
    if (!_parent->m_sqlConnector->qExecuteEx("UPDATE iam.accountDetailFields SET `fieldDescription`=:fieldDescription, `fieldType`=:fieldType, `isOptionalField`=:isOptionalField, "
                                             "`isUnique`=:isUnique, `isLoginIdentifier`=:isLoginIdentifier, `jsonExtendedAttribs`=:jsonExtendedAttribs, "
                                             "orderPriority=CASE WHEN f_groupName=:groupName THEN orderPriority ELSE "
                                             "(SELECT COALESCE(MAX(orderPriority),-1)+1 FROM iam.accountDetailFields WHERE f_groupName=:groupName) END, "
                                             "`f_groupName`=:groupName WHERE `fieldName`=:fieldName;",
                                             {{":fieldName", MAKE_VAR(STRING, fieldName)},
                                              {":fieldDescription", MAKE_VAR(STRING, details.description)},
                                              {":fieldType", MAKE_VAR(STRING, details.fieldType)},
                                              {":isOptionalField", MAKE_VAR(BOOL, details.isOptionalField)},
                                              {":isUnique", MAKE_VAR(BOOL, details.isUnique)},
                                              {":isLoginIdentifier", MAKE_VAR(BOOL, details.isLoginIdentifier)},
                                              {":jsonExtendedAttribs", MAKE_VAR(STRING, DataFormat::JSON::toString(details.extendedAttributes))}, {":groupName", MAKE_VAR(STRING, details.groupName)}}))
    {
        return UpdateAccountDetailFieldResult::DB_ERROR;
    }

    _parent->logSecurityEventOnAccountDetailFields(fieldName, SecurityEventAction::UPDATE, "Account detail field updated", performedBy, clientDetails);

    return UpdateAccountDetailFieldResult::SUCCESS;
}

IdentityManager::Accounts::RemoveAccountDetailFieldResult IdentityManager_DB::Accounts_DB::removeAccountDetailField(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                                                                    std::string_view fieldName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Step 1: Check if the field exists and if it's a login identifier.
    Abstract::BOOL isLoginIdentifier;
    bool fieldExists = _parent->m_sqlConnector->qSelectSingleRow("SELECT `isLoginIdentifier` FROM iam.accountDetailFields WHERE `fieldName` = :fieldName;",
                                                                 {{":fieldName", MAKE_VAR(STRING, fieldName)}},
                                                                 {&isLoginIdentifier});

    if (!fieldExists)
    {
        return RemoveAccountDetailFieldResult::FIELD_NOT_FOUND;
    }

    // Step 2: If this field is a login identifier, check if it's the last one.
    if (isLoginIdentifier.getValue())
    {
        Abstract::INT32 loginIdentifierCount;
        if (_parent->m_sqlConnector->qSelectSingleRow("SELECT COUNT(*) FROM iam.accountDetailFields WHERE `isLoginIdentifier` = 1;", {}, {&loginIdentifierCount}))
        {
            if (loginIdentifierCount.getValue() <= 1)
            {
                // This is the last login identifier, cannot remove it.
                return RemoveAccountDetailFieldResult::LAST_LOGIN_IDENTIFIER;
            }
        }
    }

    // Step 3: Delete the field.
    if (!_parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailFields WHERE `fieldName` = :fieldName;", {{":fieldName", MAKE_VAR(STRING, fieldName)}}))
    {
        return RemoveAccountDetailFieldResult::DB_ERROR;
    }

    _parent->logSecurityEventOnAccountDetailFields(fieldName, SecurityEventAction::DELETE, "Account detail field removed", performedBy, clientDetails);

    // Step 4: Reorder orderPriority to be contiguous [0, 1, 2, ...]

    return RemoveAccountDetailFieldResult::SUCCESS;
}

std::map<std::string, AccountDetailField> IdentityManager_DB::Accounts_DB::listAccountDetailFields()
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _listAccountDetailFields();
}
std::optional<AccountDetailField> IdentityManager_DB::Accounts_DB::getAccountDetailField(std::string_view fieldName)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    AccountDetailField field;

    // Variables para capturar valores de la base de datos
    Abstract::STRING fieldDescription, fieldType;
    Abstract::BOOL isOptionalField, isUnique, isLoginIdentifier;
    Abstract::STRING jsonExtendedAttribsText;
    Abstract::INT32 orderPriority, groupOrderPriority;
    Abstract::STRING groupName;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT fieldDescription, fieldType, isOptionalField, isUnique, isLoginIdentifier, jsonExtendedAttribs, fields.orderPriority, "
                                                  "COALESCE(fields.f_groupName, ''), COALESCE(groups.orderPriority, 2147483647) "
                                                  "FROM iam.accountDetailFields fields LEFT JOIN iam.accountDetailFieldGroups groups ON groups.groupName=fields.f_groupName "
                                                  "WHERE fieldName=:fieldName;",
                                                  {{":fieldName", MAKE_VAR(STRING, fieldName)}},
                                                  {&fieldDescription, &fieldType, &isOptionalField, &isUnique, &isLoginIdentifier, &jsonExtendedAttribsText, &orderPriority, &groupName, &groupOrderPriority}))
    {
        boost::json::value result;
        DataFormat::JSON::parse(jsonExtendedAttribsText.getValue(), result);

        field.description = fieldDescription.getValue();
        field.fieldType = fieldType.getValue();
        field.isOptionalField = isOptionalField.getValue();
        field.isUnique = isUnique.getValue();
        field.isLoginIdentifier = isLoginIdentifier.getValue();
        field.extendedAttributes = result;
        field.orderPriority = orderPriority.getValue();
        field.groupName = groupName.getValue();
        field.groupOrderPriority = groupOrderPriority.getValue();

        return field;
    }

    // Return empty optional if not found
    return std::nullopt;
}

bool IdentityManager_DB::Accounts_DB::changeAccountDetails(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID,
                                                           const std::map<std::string, std::string> &fieldsValues, bool resetAllValues)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    Transaction tg(*_parent->m_sqlConnector);

    // A retained account must never regain identifying fields after deletion.
    if (!tg.isValid() || !_doesAccountExist(accountUUID))
    {
        return false;
    }

    if (resetAllValues)
    {
        // Delete all values for the specified account
        if (!_parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailValues WHERE `f_accountUUID` = :accountUUID;", {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}))
        {
            return tg.finalize(false);
        }
    }
    else
    {
        // Delete only specified fields for the account
        for (const auto &field : fieldsValues)
        {
            if (!_parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailValues WHERE `f_accountUUID` = :accountUUID AND `f_fieldName` = :fieldName;",
                                                     {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":fieldName", MAKE_VAR(STRING, field.first)}}))
            {
                return tg.finalize(false);
            }
        }
    }

    // Insert new values
    for (const auto &field : fieldsValues)
    {
        // Validate field value against regex from iam.accountDetailFields
        Abstract::STRING regex;
        if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `fieldRegexpValidator` FROM iam.accountDetailFields WHERE `fieldName` = :fieldName;",
                                                      {{":fieldName", MAKE_VAR(STRING, field.first)}},
                                                      {&regex}))
        {
            std::regex reg(regex.getValue());
            if (!std::regex_match(field.second, reg))
            {
                // The value does not match the regex
                return tg.finalize(false);
            }
        }

        // Inserting the validated value
        if (!_parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.accountDetailValues (`f_accountUUID`, `f_fieldName`, `value`) VALUES(:accountUUID, :fieldName, :value);",
                                                 {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":fieldName", MAKE_VAR(STRING, field.first)}, {":value", MAKE_VAR(STRING, field.second)}}))
        {
            return tg.finalize(false);
        }
    }

    // Commit the transaction
    _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::UPDATE, resetAllValues ? "All account details reset" : "Account details updated", performedBy, clientDetails);

    return tg.finalize();
}

bool IdentityManager_DB::Accounts_DB::removeAccountDetail(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID, std::string_view fieldName)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    bool result = _parent->m_sqlConnector->qExecuteEx("DELETE FROM iam.accountDetailValues WHERE `f_accountUUID` = :accountUUID AND `f_fieldName` = :fieldName;",
                                                      {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":fieldName", MAKE_VAR(STRING, fieldName)}});
    if (result)
    {
        _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::DELETE, "Account detail removed", performedBy, clientDetails);
    }
    return result;
}

UpdateAccountDetailFieldValuesResult IdentityManager_DB::Accounts_DB::updateAccountDetailFieldValues(const ClientDetails &clientDetails, std::string_view performedBy, std::string_view accountUUID,
                                                                                                     const std::map<std::string, std::string> &inputFieldValues, bool isAdmin)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    DB::Common::Transaction tg(*_parent->m_sqlConnector);

    if (!tg.isValid())
    {
        UpdateAccountDetailFieldValuesResult result;
        result.status = UpdateAccountDetailFieldValuesResult::Status::DB_ERROR;
        return result;
    }

    UpdateAccountDetailFieldValuesResult result = _updateAccountDetailFieldValues(clientDetails, performedBy, accountUUID, inputFieldValues, isAdmin);
    if (result.status == UpdateAccountDetailFieldValuesResult::Status::SUCCESS)
    {
        bool finalized = tg.finalize(true);
        if (!finalized)
        {
            result.status = UpdateAccountDetailFieldValuesResult::Status::DB_ERROR;
        }
        return result;
    }
    else
    {
        tg.finalize(false);
        return result;
    }
}

/** @brief Read field definitions without reacquiring the caller's database lock. */
std::map<std::string, AccountDetailField> IdentityManager_DB::Accounts_DB::_listAccountDetailFields()
{
    std::map<std::string, AccountDetailField> fieldMap;

    // Variables para capturar valores de la base de datos
    Abstract::STRING fieldName, fieldDescription, fieldType;
    Abstract::BOOL isOptionalField, isUnique, isLoginIdentifier;
    Abstract::STRING jsonExtendedAttribsText;
    Abstract::INT32 orderPriority, groupOrderPriority;
    Abstract::STRING groupName;

    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect("SELECT fieldName, fieldDescription, fieldType, isOptionalField, isUnique, isLoginIdentifier, jsonExtendedAttribs, fields.orderPriority, "
                                                                "COALESCE(fields.f_groupName, ''), COALESCE(groups.orderPriority, 2147483647) "
                                                                "FROM iam.accountDetailFields fields LEFT JOIN iam.accountDetailFieldGroups groups ON groups.groupName=fields.f_groupName "
                                                                "ORDER BY fields.orderPriority;",
                                                                {},
                                                                {&fieldName, &fieldDescription, &fieldType, &isOptionalField, &isUnique, &isLoginIdentifier, &jsonExtendedAttribsText, &orderPriority, &groupName, &groupOrderPriority});

    if (i && i->isSuccessful())
    {
        while (i->step())
        {
            boost::json::value result;
            if (!jsonExtendedAttribsText.isNull())
            {
                DataFormat::JSON::parse(jsonExtendedAttribsText.getValue(), result);
            }

            AccountDetailField field;
            field.description = fieldDescription.getValue();
            field.fieldType = fieldType.getValue();
            field.isOptionalField = isOptionalField.getValue();
            field.isUnique = isUnique.getValue();
            field.isLoginIdentifier = isLoginIdentifier.getValue();
            field.extendedAttributes = result;
            field.orderPriority = orderPriority.getValue();
            field.groupName = groupName.getValue();
            field.groupOrderPriority = groupOrderPriority.getValue();

            fieldMap[fieldName.getValue()] = field;
        }
    }

    return fieldMap;
}

UpdateAccountDetailFieldValuesResult IdentityManager_DB::Accounts_DB::_updateAccountDetailFieldValues(const ClientDetails &clientDetails, std::string_view performedBy,
                                                                                                      std::string_view accountUUID, const std::map<std::string, std::string> &inputFieldValues,
                                                                                                      bool isAdmin)
{
    UpdateAccountDetailFieldValuesResult result;
    // Called during creation as well as profile updates, with the database lock held.
    if (!_doesAccountExist(accountUUID))
    {
        result.status = UpdateAccountDetailFieldValuesResult::Status::DB_ERROR;
        return result;
    }
    std::map<std::string, AccountDetailField> dbFieldsScheme = _listAccountDetailFields();

    // TODO: log the field update operation.
    for (const auto &[fieldName, fieldValue] : inputFieldValues)
    {
        // Validate field exists.
        if (dbFieldsScheme.find(fieldName) == dbFieldsScheme.end())
        {
            result.status = UpdateAccountDetailFieldValuesResult::Status::INVALID_FIELD;
            return result;
        }

        if (!dbFieldsScheme[fieldName].canUserEdit() && !isAdmin)
        {
            result.status = UpdateAccountDetailFieldValuesResult::Status::PERMISSION_DENIED;
            return result;
        }

        if (dbFieldsScheme[fieldName].fieldType == "IMAGE")
        {
            // Validate every submitted image against its current policy before any database mutation.
            if (!AccountImage::validate(fieldValue, dbFieldsScheme[fieldName].extendedAttributes))
            {
                result.status = UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED;
                return result;
            }
            continue;
        }

        std::string regexpValidator = std::string(dbFieldsScheme[fieldName].getRegexpValidatorText());
        if (!regexpValidator.empty())
        {
            try
            {
                boost::regex regExp(regexpValidator);
                if (!boost::regex_search(fieldValue, regExp))
                {
                    result.regexInvalidFields.insert(fieldName);
                }
            }
            catch (const boost::regex_error &)
            {
                // if not defined, continue.
            }
        }
    }

    if (!result.regexInvalidFields.empty())
    {
        result.status = UpdateAccountDetailFieldValuesResult::Status::REGEX_VALIDATION_FAILED;
        return result;
    }

    // Validate that login-identifier values do not collide with values from other accounts.
    for (const auto &[fieldName, fieldValue] : inputFieldValues)
    {
        if (dbFieldsScheme.find(fieldName) != dbFieldsScheme.end() && dbFieldsScheme[fieldName].isLoginIdentifier)
        {
            Abstract::INT32 conflictCount;
            if (_parent->m_sqlConnector->qSelectSingleRow(
                    R"(SELECT COUNT(*) FROM iam.accountDetailValues vadv
                       INNER JOIN iam.accountDetailFields vadf ON vadf.fieldName = vadv.f_fieldName
                       WHERE vadf.isLoginIdentifier = 1
                         AND vadv.value = :value
                         AND vadv.f_accountUUID != :accountUUID)",
                    {{":value", MAKE_VAR(STRING, fieldValue)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                    {&conflictCount}))
            {
                if (conflictCount.getValue() > 0)
                {
                    result.duplicateFields.insert(fieldName);
                }
            }
        }
    }

    if (!result.duplicateFields.empty())
    {
        result.status = UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_LOGIN_IDENTIFIER;
        return result;
    }

    // Validate that unique values do not collide with values from other accounts.
    for (const auto &[fieldName, fieldValue] : inputFieldValues)
    {
        if (dbFieldsScheme.find(fieldName) != dbFieldsScheme.end() && dbFieldsScheme[fieldName].isUnique)
        {
            Abstract::INT32 conflictCount;
            if (_parent->m_sqlConnector->qSelectSingleRow(
                    R"(SELECT COUNT(*) FROM iam.accountDetailValues vadv
                       INNER JOIN iam.accountDetailFields vadf ON vadf.fieldName = vadv.f_fieldName
                       WHERE vadf.isUnique = 1
                         AND vadf.fieldName = :fieldName
                         AND vadv.value = :value
                         AND vadv.f_accountUUID != :accountUUID)",
                    {{":fieldName", MAKE_VAR(STRING, fieldName)}, {":value", MAKE_VAR(STRING, fieldValue)}, {":accountUUID", MAKE_VAR(STRING, accountUUID)}},
                    {&conflictCount}))
            {
                if (conflictCount.getValue() > 0)
                {
                    result.uniqueInvalidFields.insert(fieldName);
                }
            }
        }
    }

    if (!result.uniqueInvalidFields.empty())
    {
        result.status = UpdateAccountDetailFieldValuesResult::Status::DUPLICATE_UNIQUE_FIELD;
        return result;
    }

    // Image removal is explicit: preserve omitted images, including fields hidden by policy.
    // Retain the existing replacement semantics for non-image account details.
    for (const auto &[fieldName, field] : dbFieldsScheme)
    {
        if ((!isAdmin && !field.canUserEdit()) || (field.fieldType == "IMAGE" && !inputFieldValues.count(fieldName)))
        {
            continue;
        }
        if (!_parent->m_sqlConnector->qExecuteEx(
            "DELETE FROM iam.accountDetailValues WHERE f_accountUUID=:account AND f_fieldName=:field;",
            {{":account", MAKE_VAR(STRING, accountUUID)}, {":field", MAKE_VAR(STRING, fieldName)}}))
        {
            result.status = UpdateAccountDetailFieldValuesResult::Status::DB_ERROR;
            return result;
        }
    }

    // All validation completed successfully; store the original accepted field values.
    for (const auto &[fieldName, fieldValue] : inputFieldValues)
    {
        if (dbFieldsScheme.find(fieldName) != dbFieldsScheme.end())
        {
            if (!_parent->m_sqlConnector->qExecuteEx("INSERT INTO iam.accountDetailValues (`f_accountUUID`, `f_fieldName`, `value`) VALUES(:accountUUID, :fieldName, :value);",
                                                     {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":fieldName", MAKE_VAR(STRING, fieldName)}, {":value", MAKE_VAR(STRING, fieldValue)}}))
            {
                _parent->m_sqlConnector->rollbackTransaction();
                result.status = UpdateAccountDetailFieldValuesResult::Status::DB_ERROR;
                return result;
            }
        }
    }

    _parent->logSecurityEventOnAccounts(accountUUID, SecurityEventAction::UPDATE, "Account detail field values updated", performedBy, clientDetails);
    return result;
}

std::map<std::string, AccountDetailFieldValue> IdentityManager_DB::Accounts_DB::getAccountDetailFieldValues(std::string_view accountUUID, const AccountDetailsToShow &detailsToShow)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    std::map<std::string, AccountDetailFieldValue> detailValues;
    if (!_doesAccountExist(accountUUID))
    {
        return detailValues;
    }

    Abstract::STRING fieldName, fieldDescription, fieldType, jsonExtendedAttribsText, value;
    Abstract::INT32 orderPriority, groupOrderPriority;
    Abstract::STRING groupName;

    std::string query = R"(
                             SELECT vadf.fieldName, vadf.fieldDescription, vadf.fieldType, vadf.jsonExtendedAttribs, vadf.orderPriority, vadv.value, COALESCE(vadf.f_groupName, ''), COALESCE(groups.orderPriority, 2147483647)
                             FROM iam.accountDetailFields vadf
                             LEFT JOIN iam.accountDetailFieldGroups groups ON groups.groupName=vadf.f_groupName
                             LEFT JOIN iam.accountDetailValues vadv ON vadf.fieldName = vadv.f_fieldName
                             AND vadv.f_accountUUID = :accountUUID
                             WHERE (:includeImages = 1 OR vadf.fieldType != 'IMAGE')
                             ORDER BY groups.orderPriority IS NULL, groups.orderPriority, groups.groupName, vadf.orderPriority, vadf.fieldName
                         )";

    std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelect(query,
                                                                {{":accountUUID", MAKE_VAR(STRING, accountUUID)},
                                                                 {":includeImages", MAKE_VAR(BOOL, detailsToShow == AccountDetailsToShow::ALL || detailsToShow == AccountDetailsToShow::APISYNC)}},
                                                                {&fieldName, &fieldDescription, &fieldType, &jsonExtendedAttribsText, &orderPriority, &value, &groupName, &groupOrderPriority});

    if (i && i->isSuccessful())
    {
        while (i->step())
        {
            boost::json::value extendedAttributes;
            if (!jsonExtendedAttribsText.isNull())
            {
                DataFormat::JSON::parse(jsonExtendedAttribsText.getValue(), extendedAttributes);
            }

            bool visible = false;

            switch (detailsToShow)
            {
            case AccountDetailsToShow::SEARCH:
                visible = DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "visibility"), "includeInSearch", false);
                break;
            case AccountDetailsToShow::COLUMNVIEW:
                visible = DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "visibility"), "includeInColumnView", false);
                break;
            case AccountDetailsToShow::TOKEN:
                visible = DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "visibility"), "includeInToken", false);
                break;
            case AccountDetailsToShow::APISYNC:
                visible = DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "visibility"), "includeInAPISync", false);
                break;
            case AccountDetailsToShow::IDENTITY:
            case AccountDetailsToShow::ALL:
            default:
                // no additional filter for ALL
                visible = true;
                break;
            }

            visible &= DataFormat::JSON::ASBOOL(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "security"), "canUserView", false);

            // Images never travel in tokens or searchable identity data, even with legacy flags.
            if (fieldType.getValue() == "IMAGE" && (detailsToShow == AccountDetailsToShow::TOKEN
                || detailsToShow == AccountDetailsToShow::SEARCH || detailsToShow == AccountDetailsToShow::COLUMNVIEW))
            {
                visible = false;
            }

            if (visible)
            {
                AccountDetailFieldValue field;
                field.name = fieldName.getValue();
                field.description = fieldDescription.getValue();
                field.fieldType = fieldType.getValue();
                field.fieldRegexpValidator = DataFormat::JSON::ASSTRING(DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes, "behavior"), "regexpValidator", ""); // TODO: remover esta linea
                field.extendedAttribs = extendedAttributes;
                field.orderPriority = orderPriority.getValue();
                field.groupName = groupName.getValue();
                field.groupOrderPriority = groupOrderPriority.getValue();

                if (value.isNull())
                {
                    field.value = std::nullopt;
                }
                else
                {
                    field.value = value.getValue();
                }

                detailValues[fieldName.getValue()] = field;
            }
        }
    }

    return detailValues;
}
