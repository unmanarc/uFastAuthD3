#include "identitymanager_db.h"
#include "globals.h"

#include <Mantids30/DataFormat/JSON/datatables.h>


#include <Mantids30/Core/Memory/a_bool.h>
#include <Mantids30/Core/Memory/a_bin.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_int32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_uint32.h>
#include <Mantids30/Core/Memory/a_uint64.h>
#include <Mantids30/Core/Memory/a_var.h>
#include <memory>

using namespace Mantids30::Core::Memory;
using namespace Mantids30::DB::Common;
using namespace Mantids30;

namespace
{
/** @brief Classify sessions at one request timestamp, independently of expiration cleanup. */
const std::string SESSION_STATUS_SQL = R"(CASE
    WHEN logoutDateTime IS NOT NULL THEN
        CASE WHEN logoutReason = 2 THEN 'expired' ELSE 'closed' END
    WHEN refreshTokenExpiration IS NULL OR refreshTokenExpiration <= :now THEN 'expired'
    WHEN accessTokenExpiration > :now THEN 'active'
    ELSE 'idle'
END)";
}

/** @brief Fail closed when the refresh token has no matching live server session. */
bool IdentityManager_DB::AuthController_DB::isApplicationSessionActive(std::string_view accountUUID, std::string_view appName, std::string_view refresherTokenId)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);
    const auto query = _parent->m_sqlConnector->qSelect(
        "SELECT id FROM logs.applicationAccess_accountSessions "
        "WHERE f_accountUUID=:accountUUID AND f_appName=:appName AND refresherTokenId=:tokenId "
        "AND logoutDateTime IS NULL AND refreshTokenExpiration > :now LIMIT 1;",
        {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":appName", MAKE_VAR(STRING, appName)},
         {":tokenId", MAKE_VAR(STRING, refresherTokenId)}, {":now", MAKE_VAR(DATETIME, time(nullptr))}}, {});
    if (!query || !query->isSuccessful())
    {
        LOG_APP->log1(__func__, accountUUID, Runtime::Logs::LogLevel::ERROR,
                      "Failed to query active sessions for application '%s'.", std::string(appName).c_str());
        return false;
    }
    // An absent or expired session is a normal negative result, logged by the validator.
    return query->step();
}

/** @brief Count open sessions with valid access tokens, excluding renewable idle sessions. */
uint32_t IdentityManager_DB::AuthController_DB::getAccountActiveSessionsCount(std::string_view accountUUID)
{
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    time_t now = time(nullptr);
    Abstract::UINT32 count;

    if (_parent->m_sqlConnector->qSelectSingleRow("SELECT COUNT(*) FROM logs.applicationAccess_accountSessions "
                                                  "WHERE `f_accountUUID`=:accountUUID "
                                                  "  AND (" + SESSION_STATUS_SQL + ") = 'active';",
                                                  {{":accountUUID", MAKE_VAR(STRING, accountUUID)}, {":now", MAKE_VAR(DATETIME, now)}}, {&count}))
    {
        return count.getValue();
    }
    return 0;
}

/** @brief Search account-scoped history with server-side status filters and pagination. */
boost::json::value IdentityManager_DB::AuthController_DB::searchAccountSessions(std::string_view accountUUID, const boost::json::value &dataTablesFilters)
{
    boost::json::object result{
        {"data", boost::json::array{}},
        {"draw", Mantids30::DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters, "draw")},
    };
    std::shared_lock<std::shared_mutex> lock(_parent->m_mutex);

    uint64_t offset = DataFormat::JSON::ASUINT64(dataTablesFilters, "start", 0);
    uint64_t limit = DataFormat::JSON::ASUINT64(dataTablesFilters, "length", 0);

    std::string orderByStatement = DataFormat::JSON::DataTables::getOrderByStatement(dataTablesFilters);
    const boost::json::value &searchFilter = Mantids30::DataFormat::JSON::MEMBER_OR_NULL(dataTablesFilters, "search");
    std::string searchValue (DataFormat::JSON::ASSTRING(searchFilter, "value", ""));
    std::string whereFilters;
    const std::string statusFilter(DataFormat::JSON::ASSTRING(dataTablesFilters, "sessionStatus", "all"));

    std::string sqlQueryStr = R"(
           SELECT `f_accountUUID`, `f_schemeId`, `f_appName`,
                  `loginDateTime`, `loginIP`, `loginTLSCN`, `loginUserAgent`,
                  `refresherTokenId`, `accessTokenId`,
                  `accessTokenExpiration`, `refreshTokenExpiration`,
                  `logoutDateTime`, `logoutReason`, )" + SESSION_STATUS_SQL + R"( AS sessionStatus, app.appIcon
           FROM logs.applicationAccess_accountSessions
           LEFT JOIN iam.applications app ON app.appName = f_appName
           WHERE `f_accountUUID` = :ACCOUNTNAME
           )";

    // Build params map
    std::map<std::string, std::shared_ptr<Abstract::Var>> params;
    params[":ACCOUNTNAME"] = MAKE_VAR(STRING, accountUUID);
    params[":now"] = MAKE_VAR(DATETIME, time(nullptr));

    // Keep account ownership in the base query so recordsTotal never includes other users.
    if (statusFilter != "all")
    {
        whereFilters = "(" + SESSION_STATUS_SQL + ")";
        if (statusFilter == "open")
        {
            whereFilters += " IN ('active', 'idle')";
        }
        else if (statusFilter == "closed")
        {
            whereFilters += " IN ('closed', 'expired')";
        }
        else
        {
            whereFilters += " = :SESSIONSTATUS";
            params[":SESSIONSTATUS"] = MAKE_VAR(STRING, statusFilter);
        }
    }

    if (!searchValue.empty())
    {
        searchValue = "%" + searchValue + "%";
        if (!whereFilters.empty())
        {
            whereFilters += " AND ";
        }
        whereFilters += "(`f_appName` LIKE :SEARCH OR `loginIP` LIKE :SEARCH)";
        params[":SEARCH"] = MAKE_VAR(STRING, searchValue);
    }

    {
        Abstract::STRING f_accountUUID, f_schemeId, f_appName, loginDateTime, loginIP, loginTLSCN, loginUserAgent;
        Abstract::STRING refresherTokenId, accessTokenId, sessionStatus;
        Abstract::BINARY appIcon;
        Abstract::DATETIME accessTokenExpiration, refreshTokenExpiration, logoutDateTime;
        Abstract::UINT32 logoutReason;

        std::shared_ptr<Query> i = _parent->m_sqlConnector->qSelectWithFilters(sqlQueryStr, whereFilters, params,
                                                                               {&f_accountUUID, &f_schemeId, &f_appName, &loginDateTime, &loginIP, &loginTLSCN, &loginUserAgent, &refresherTokenId,
                                                                                &accessTokenId, &accessTokenExpiration, &refreshTokenExpiration, &logoutDateTime, &logoutReason, &sessionStatus, &appIcon},
                                                                               orderByStatement, limit, offset);

        while (i && i->isSuccessful() && i->step())
        {
            boost::json::object row{
                {"f_accountUUID",          f_accountUUID.getValue()},
                {"f_schemeId",             f_schemeId.getValue()},
                {"f_appName",              f_appName.getValue()},
                // Return only the public icon; retain historical rows when an application is absent.
                {"icon",                   appIcon.isNull() ? boost::json::value(nullptr) : boost::json::value(ApplicationBranding::imageDataURL(appIcon.toString()))},
                {"loginDateTime",          loginDateTime.getValue()},
                {"loginIP",                loginIP.getValue()},
                {"loginTLSCN",             loginTLSCN.getValue()},
                {"loginUserAgent",         loginUserAgent.getValue()},
                {"refresherTokenId",       refresherTokenId.getValue()},
                {"accessTokenId",          accessTokenId.getValue()},
                {"accessTokenExpiration",  accessTokenExpiration.getValue()},
                {"refreshTokenExpiration", refreshTokenExpiration.getValue()},
                {"logoutDateTime",         logoutDateTime.toJSON()},
                {"logoutReason",           logoutReason.getValue()},
                // Use the same server-side status for counting, filtering, and display.
                {"sessionStatus",          sessionStatus.getValue()},
                {"isActive",               sessionStatus.getValue() == "active"},
            };

            result["data"].as_array().push_back(row);
        }

        if (i)
        {
            result["recordsTotal"] = i->getTotalRecordsCount();
            result["recordsFiltered"] = i->getFilteredRecordsCount();
        }
    }

    return result;
}

void IdentityManager_DB::AuthController_DB::markExpiredAuthLogSessions()
{
    std::unique_lock<std::shared_mutex> lock(_parent->m_mutex);

    time_t now = time(nullptr);

    // Mark entries where refreshToken has expired (covers both access and refresh)
    _parent->m_sqlConnector->qExecuteEx(
        R"(UPDATE logs.applicationAccess_accountSessions
           SET logoutReason = 2, logoutDateTime = CURRENT_TIMESTAMP
           WHERE refreshTokenExpiration < CURRENT_TIMESTAMP
           AND logoutReason IS NULL)",
        {{":now", MAKE_VAR(DATETIME, now)}});
}
