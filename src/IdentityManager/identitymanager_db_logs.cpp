/** @file @brief Bounded, parameterized searches over persisted administration logs. */
#include "identitymanager_db.h"

#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_int64.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <boost/algorithm/string/replace.hpp>
#include <iterator>

using namespace Mantids30;
using namespace Mantids30::Core::Memory;

namespace
{
/** @brief Escape LIKE metacharacters so user-entered search terms remain literal. */
std::string literalPattern(std::string value)
{
    boost::replace_all(value, "\\", "\\\\");
    boost::replace_all(value, "%", "\\%");
    boost::replace_all(value, "_", "\\_");
    return "%" + value + "%";
}

/** @brief Parse stored numeric event codes without throwing on malformed historical data. */
uint16_t eventCode(const std::string &value)
{
    uint16_t code = 65535;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), code);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() ? code : 65535;
}
}

std::optional<boost::json::object> IdentityManager_DB::searchAdminLogs(std::string_view view, const boost::json::value &filters)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    const time_t now = time(nullptr);
    const bool sessions = view == "current" || view == "history";
    std::map<std::string, std::shared_ptr<Abstract::Var>> params;
    std::string source;
    if (sessions)
    {
        // Match account history: idle sessions can renew; expired sessions cannot.
        source = R"(SELECT CAST(id AS TEXT) AS eventId, loginDateTime AS occurredAt,
            f_accountUUID AS accountUUID, f_appName AS appName, loginIP AS ip,
            loginUserAgent AS userAgent, loginTLSCN AS tlsCN,
            CASE WHEN logoutDateTime IS NOT NULL THEN
                CASE WHEN logoutReason=2 THEN 'expired' ELSE 'closed' END
                WHEN refreshTokenExpiration IS NULL OR refreshTokenExpiration<=:now THEN 'expired'
                WHEN accessTokenExpiration>:now THEN 'active' ELSE 'idle' END AS status,
            'sessions' AS category, '' AS description, '' AS actor,
            CAST(f_schemeId AS TEXT) AS target, accessTokenExpiration AS accessExpiresAt,
            refreshTokenExpiration AS refreshExpiresAt, logoutDateTime AS endedAt,
            CAST(logoutReason AS TEXT) AS code FROM logs.applicationAccess_accountSessions)";
        params[":now"] = MAKE_VAR(DATETIME, now);
    }
    else if (view == "authentication")
    {
        // A factor check is not a completed login; preserve warnings separately from failures.
        source = R"(SELECT CAST(rowid AS TEXT) AS eventId, logDateTime AS occurredAt,
            f_accountUUID AS accountUUID, '' AS appName, logIP AS ip,
            logUserAgent AS userAgent, logTLSCN AS tlsCN,
            CASE logStatus WHEN 0 THEN 'success' WHEN 100 THEN 'expired_credential'
                WHEN 113 THEN 'change_required' ELSE 'failed' END AS status,
            'authentication' AS category, '' AS description, '' AS actor,
            CAST(f_slotId AS TEXT) AS target, '' AS accessExpiresAt,
            '' AS refreshExpiresAt, '' AS endedAt, CAST(logStatus AS TEXT) AS code
            FROM logs.authEvents_accountCredentialValidation)";
    }
    else if (view == "audit")
    {
        struct AuditSource
        {
            const char *table;
            const char *category;
            const char *account;
            const char *app;
            const char *target;
        };
        // Only these static identifiers enter SQL. Deleted entities remain visible in history.
        const std::array<AuditSource, 9> sources{{
            {"securityEvents_accounts", "accounts", "f_accountUUID", "''", "f_accountUUID"},
            {"securityEvents_accountCredentials", "credentials", "f_accountUUID", "''", "CAST(f_slotId AS TEXT)"},
            {"securityEvents_authenticationSlots", "slots", "''", "''", "CAST(f_slotId AS TEXT)"},
            {"securityEvents_authenticationSchemes", "schemes", "''", "''", "CAST(f_schemeId AS TEXT)"},
            {"securityEvents_accountFields", "fields", "''", "''", "f_fieldName"},
            {"securityEvents_applications", "applications", "''", "f_appName", "f_appName"},
            {"securityEvents_applicationRole", "roles", "f_accountUUID", "f_appName", "f_roleName"},
            {"securityEvents_applicationActivities", "activities", "''", "f_appName", "f_activityName"},
            {"securityEvents_applicationScopes", "scopes", "f_accountUUID", "f_appName", "f_scopeId"}
        }};
        std::string actionCase = "CASE eventAction";
        for (uint8_t action = 0; action <= static_cast<uint8_t>(SecurityEventAction::ENABLE); ++action)
        {
            actionCase += " WHEN " + std::to_string(action) + " THEN '" + SecurityEventActionToString(static_cast<SecurityEventAction>(action)) + "'";
        }
        actionCase += " ELSE 'UNKNOWN' END";
        for (const auto &entry : sources)
        {
            if (!source.empty())
            {
                source += " UNION ALL ";
            }
            source += "SELECT '" + std::string(entry.category) + ":'||id AS eventId, eventDateTime AS occurredAt, " +
                      entry.account + " AS accountUUID, " + entry.app + " AS appName, clientIP AS ip, "
                      "clientUserAgent AS userAgent, clientTLSCN AS tlsCN, " + actionCase + " AS status, '" +
                      entry.category + "' AS category, eventDescription AS description, f_performedBy AS actor, " +
                      entry.target + " AS target, '' AS accessExpiresAt, '' AS refreshExpiresAt, '' AS endedAt, "
                      "CAST(eventAction AS TEXT) AS code FROM logs." + entry.table;
        }
    }
    else
    {
        return std::nullopt;
    }

    // The current view excludes retained sessions for deleted identities and applications.
    const std::string base = " FROM (" + source + ") AS events WHERE 1=1" +
        (view == "current" ? " AND status IN ('active','idle')"
            " AND accountUUID<>'00000000-0000-4000-8000-000000000000'"
            " AND EXISTS(SELECT 1 FROM iam.accounts a WHERE a.accountUUID=events.accountUUID AND a.isDeleted=0)"
            " AND EXISTS(SELECT 1 FROM iam.applications a WHERE a.appName=events.appName)" : "");
    std::string where;
    for (const auto field : {"accountUUID", "appName", "ip", "category", "status"})
    {
        const auto value = DataFormat::JSON::ASSTRING(filters, field, "");
        if (value.empty() || ((std::string_view(field) == "category" || std::string_view(field) == "status") && value == "all"))
        {
            continue;
        }
        if (std::string_view(field) == "status" && (value == "open" || value == "ended"))
        {
            where += value == "open" ? " AND status IN ('active','idle')" : " AND status IN ('closed','expired')";
        }
        else
        {
            const auto parameter = ":filter_" + std::string(field);
            where += " AND " + std::string(field) + "=" + parameter;
            params[parameter] = MAKE_VAR(STRING, value);
        }
    }
    const auto search = DataFormat::JSON::ASSTRING(filters, "search", "");
    if (!search.empty())
    {
        where += R"( AND (accountUUID LIKE :search ESCAPE '\' OR appName LIKE :search ESCAPE '\'
            OR ip LIKE :search ESCAPE '\' OR userAgent LIKE :search ESCAPE '\'
            OR actor LIKE :search ESCAPE '\' OR target LIKE :search ESCAPE '\'
            OR description LIKE :search ESCAPE '\'))";
        params[":search"] = MAKE_VAR(STRING, literalPattern(std::string(search)));
    }
    for (const auto field : {"from", "to"})
    {
        if (filters.as_object().contains(field))
        {
            const auto parameter = ":date_" + std::string(field);
            where += " AND datetime(occurredAt)" + std::string(std::string_view(field) == "from" ? ">=" : "<=") + "datetime(" + parameter + ")";
            params[parameter] = MAKE_VAR(DATETIME, static_cast<time_t>(DataFormat::JSON::ASUINT64(filters, field, 0)));
        }
    }
    // Recheck the ordering allowlist at the storage boundary as well.
    const std::array<std::string_view, 6> sorts{"occurredAt", "accountUUID", "appName", "ip", "status", "category"};
    const auto sort = DataFormat::JSON::ASSTRING(filters, "sort", "occurredAt");
    const auto direction = DataFormat::JSON::ASSTRING(filters, "direction", "desc");
    const std::string order(std::find(sorts.begin(), sorts.end(), sort) != sorts.end() ? sort : "occurredAt");
    const uint64_t length = std::clamp<uint64_t>(DataFormat::JSON::ASUINT64(filters, "length", 25), 1, 100);
    const uint64_t start = std::min<uint64_t>(DataFormat::JSON::ASUINT64(filters, "start", 0), 10000000);

    Abstract::INT64 total, filtered, accountsCount;
    if (!m_sqlConnector->qSelectSingleRow("SELECT COUNT(*)" + base, params, {&total}) ||
        !m_sqlConnector->qSelectSingleRow("SELECT COUNT(*),COUNT(DISTINCT NULLIF(accountUUID,''))" + base + where, params, {&filtered, &accountsCount}))
    {
        return std::nullopt;
    }
    const std::array<std::string, 16> columns{"eventId", "occurredAt", "accountUUID", "appName", "ip", "userAgent", "tlsCN", "status",
                                             "category", "description", "actor", "target", "accessExpiresAt", "refreshExpiresAt", "endedAt", "code"};
    std::array<Abstract::STRING, 16> values;
    std::vector<Abstract::Var *> outputs;
    std::transform(values.begin(), values.end(), std::back_inserter(outputs), [](auto &value) { return &value; });
    auto query = m_sqlConnector->qSelect("SELECT *" + base + where + " ORDER BY " + order +
        (direction == "asc" ? " ASC" : " DESC") + ",eventId DESC LIMIT :limit OFFSET :offset",
        [&]() {
            auto pageParams = params;
            pageParams[":limit"] = MAKE_VAR(INT64, static_cast<int64_t>(length));
            pageParams[":offset"] = MAKE_VAR(INT64, static_cast<int64_t>(start));
            return pageParams;
        }(), outputs);
    if (!query || !query->isSuccessful())
    {
        return std::nullopt;
    }
    boost::json::array rows;
    while (query->step())
    {
        boost::json::object row;
        for (size_t index = 0; index < columns.size(); ++index)
        {
            row[columns[index]] = values[index].isNull() ? "" : values[index].getValue();
        }
        if (view == "authentication")
        {
            row["description"] = authResultToString(static_cast<AuthenticationResult>(eventCode(values.back().getValue())));
        }
        rows.push_back(std::move(row));
    }
    if (!query->isSuccessful())
    {
        return std::nullopt;
    }
    // Release the connector's query lock before resolving display templates with further reads.
    query.reset();
    lock.unlock();
    std::map<std::string, std::string> displayNames;
    for (auto &row : rows)
    {
        const std::string account(DataFormat::JSON::ASSTRING(row, "accountUUID", ""));
        if (!account.empty() && !displayNames.count(account))
        {
            displayNames[account] = accounts->getAccountDisplayName(account);
        }
        row.as_object()["displayName"] = account.empty() ? "" : displayNames[account];
    }
    return boost::json::object{{"data", std::move(rows)}, {"recordsTotal", total.getValue()},
                               {"recordsFiltered", filtered.getValue()}, {"accountsCount", accountsCount.getValue()},
                               {"generatedAt", now}, {"start", start}, {"length", length}};
}
