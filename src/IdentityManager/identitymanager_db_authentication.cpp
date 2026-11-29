#include "identitymanager_db.h"

#include <Mantids30/DataFormat/JSON/datatables.h>


#include <Mantids30/Core/Memory/a_bool.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_int32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_uint32.h>
#include <Mantids30/Core/Memory/a_uint64.h>
#include <Mantids30/Core/Memory/a_var.h>
#include <optional>

using namespace Mantids30::Core::Memory;
using namespace Mantids30::DB::Common;
using namespace Mantids30;


std::string IdentityManager_DB::AuthController_DB::getAccountConfirmationToken(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    Abstract::STRING token;
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT confirmationToken FROM iam.accountsActivationToken WHERE `f_accountUUID`=:accountUUID LIMIT 1;",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {&token}))
    {
        return token.getValue();
    }
    return "";
}
/** @brief Read the tracked last login and matching session's client details, if retained. */
IdentityManager::LastAccountAccessResult IdentityManager_DB::AuthController_DB::getAccountLastAccess(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    IdentityManager::LastAccountAccessResult result;
    Abstract::DATETIME lastLogin;
    Abstract::STRING appName, ipAddress, userAgent;
    // Resolve ties by insertion order and retain the login timestamp if its history was removed.
    if (_parent->m_sqlConnector->qSelectSingleRow(R"(
        SELECT last.lastLogin, last.f_appName, session.loginIP, session.loginUserAgent
        FROM logs.applicationAccess_accountLastLogin AS last
        LEFT JOIN logs.applicationAccess_accountSessions AS session ON session.id = (
            SELECT id FROM logs.applicationAccess_accountSessions
            WHERE f_accountUUID = last.f_accountUUID AND f_appName = last.f_appName
              AND loginDateTime = last.lastLogin
            ORDER BY id DESC LIMIT 1
        )
        WHERE last.f_accountUUID = :accountUUID
        ORDER BY last.lastLogin DESC, session.id DESC LIMIT 1;)",
        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {&lastLogin, &appName, &ipAddress, &userAgent}))
    {
        result.lastAccess = {lastLogin.getValue(), appName.getValue(), ipAddress.getValue(), userAgent.getValue()};
    }

    Abstract::DATETIME validUntil;

    // Read any explicitly granted inactivity extension.
    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT `validUntil` FROM iam.inactivityExtensions "
                                                  "WHERE `accountUUID` = :accountUUID;",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}}, {&validUntil}))
    {
        result.inactivityExtensionUntil = validUntil.getValue();
    }

    return result;
}

// ------------------------------------------------------------------------
// Application Auth Log - Logout and Token tracking
// ------------------------------------------------------------------------
bool IdentityManager_DB::AuthController_DB::updateApplicationAuthLogAccessTokenId(std::string_view accountUUID, std::string_view appName, std::string_view refresherTokenId,
                                                                                  std::string_view accessTokenId, const time_t &accessTokenExpiration)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    // Update the log entry identified by the refresher token id (use subquery to find the most recent matching row)
    return _parent->m_sqlConnector->qExecuteEx("UPDATE logs.applicationAccess_accountSessions "
                                                "SET `accessTokenId` = :accessTokenId, "
                                                "`accessTokenExpiration` = :accessTokenExpiration "
                                                "WHERE id = ("
                                                "    SELECT id FROM logs.applicationAccess_accountSessions "
                                                "    WHERE `f_accountUUID` = :accountUUID "
                                                "      AND `f_appName` = :appName "
                                                "      AND `refresherTokenId` = :refresherTokenId "
                                                "    ORDER BY `loginDateTime` DESC LIMIT 1"
                                                ");",
                                               {{":accessTokenId", MAKE_VAR(STRING, accessTokenId)},
                                                {":accessTokenExpiration", MAKE_VAR(DATETIME, accessTokenExpiration)},
                                                {":accountUUID", MAKE_VAR(STRING, accountUUID)},
                                                {":appName", MAKE_VAR(STRING, appName)},
                                                {":refresherTokenId", MAKE_VAR(STRING, refresherTokenId)}});
}

bool IdentityManager_DB::AuthController_DB::logoutApplicationAuthLog(std::string_view accountUUID, std::string_view appName, std::string_view refresherTokenId, LogoutReason reason)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    return _parent->m_sqlConnector->qExecuteEx("UPDATE logs.applicationAccess_accountSessions "
                                                "SET `logoutDateTime` = CURRENT_TIMESTAMP, "
                                                "    `logoutReason` = :reason "
                                                "WHERE id = ("
                                                "    SELECT id FROM logs.applicationAccess_accountSessions "
                                                "    WHERE `f_accountUUID` = :accountUUID "
                                                "      AND `f_appName` = :appName "
                                                "      AND `refresherTokenId` = :refresherTokenId "
                                                "      AND `logoutDateTime` IS NULL "
                                                "    ORDER BY `loginDateTime` DESC LIMIT 1"
                                                ");",
                                               {{":accountUUID", MAKE_VAR(STRING, accountUUID)},
                                                {":appName", MAKE_VAR(STRING, appName)},
                                                {":refresherTokenId", MAKE_VAR(STRING, refresherTokenId)},
                                                {":reason", MAKE_VAR(INT32, static_cast<int>(reason))}});
}

/** @brief Record a login and its client details using one shared timestamp. */
void IdentityManager_DB::AuthController_DB::insertApplicationAccountAccessAuthLog(std::string_view accountUUID, std::string_view appName, const uint32_t &schemeId,
                                                                                  const ClientDetails &clientDetails, std::string_view refresherTokenId, std::string_view accessTokenId,
                                                                                  const time_t &accessTokenExpiration, const time_t &refreshTokenExpiration)
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);
    const time_t loginTime = time(nullptr);

    // Use INSERT OR REPLACE to handle upsert logic for accountsLastAccessToApplication
    _parent->m_sqlConnector->qExecuteEx("INSERT OR REPLACE INTO logs.applicationAccess_accountLastLogin (`f_accountUUID`, `f_appName`, `lastLogin`) "
                                        "VALUES (:accountUUID, :appName, :loginDateTime);",
                                        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)},
                                         {":loginDateTime", MAKE_VAR(DATETIME, loginTime)}});
    // Insert into the login history log
    _parent->m_sqlConnector
        ->qExecuteEx("INSERT INTO logs.applicationAccess_accountSessions(`f_accountUUID`, `f_schemeId`, `f_appName`, `loginDateTime`, `loginIP`, `loginTLSCN`, `loginUserAgent`, `loginExtraData`, "
                     "`refresherTokenId`, `accessTokenId`, `accessTokenExpiration`, `refreshTokenExpiration`) "
                     "VALUES (:accountUUID, :schemeId, :appName, :loginDateTime, :loginIP, :loginTLSCN, :loginUserAgent, :loginExtraData, :refresherTokenId, :accessTokenId, "
                     ":accessTokenExpiration, :refreshTokenExpiration);",
                     {{":accountUUID", MAKE_VAR(STRING, accountUUID)},
                      {":schemeId", MAKE_VAR(UINT32, schemeId)},
                      {":appName", MAKE_VAR(STRING, appName)},
                      {":loginDateTime", MAKE_VAR(DATETIME, loginTime)},
                      {":loginIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
                      {":loginTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
                      {":loginUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
                      {":loginExtraData", MAKE_VAR(STRING, clientDetails.extraData)},
                      {":refresherTokenId", MAKE_VAR(STRING, refresherTokenId)},
                      {":accessTokenId", MAKE_VAR(STRING, accessTokenId)},
                      {":accessTokenExpiration", MAKE_VAR(DATETIME, accessTokenExpiration)},
                      {":refreshTokenExpiration", MAKE_VAR(DATETIME, refreshTokenExpiration)}});
}
