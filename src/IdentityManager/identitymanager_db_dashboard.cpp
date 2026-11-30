#include "identitymanager_db.h"
#include "globals.h"

#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_int64.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <array>
#include <boost/algorithm/string/predicate.hpp>
#include <set>

using namespace Mantids30::Core::Memory;

std::optional<boost::json::object> IdentityManager_DB::getAdminDashboard()
{
    // Prevent application writes between aggregates and use one UTC reference time.
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    const time_t now = time(nullptr);
    constexpr time_t day = 24 * 60 * 60;
    const time_t weekStart = now - now % day - 6 * day;
    const std::map<std::string, time_t> timestamps{
        {":now", now}, {":dayAgo", now - day}, {":weekAgo", now - 7 * day},
        {":soon", now + 7 * day}, {":weekStart", weekStart}};

    /** @brief Read named counts together; never represent a failed query as healthy zeroes. */
    const auto readCounts = [&](const std::string &sql, std::initializer_list<const char *> names) -> std::optional<boost::json::object> {
        // SQLite COUNT returns signed 64-bit integers; serialize nonnegative counts as JSON uint64.
        std::vector<std::unique_ptr<Abstract::INT64>> values;
        std::vector<Abstract::Var *> outputs;
        std::map<std::string, std::shared_ptr<Abstract::Var>> inputs;
        for (const auto &timestamp : timestamps)
        {
            if (sql.find(timestamp.first) != std::string::npos)
            {
                inputs[timestamp.first] = MAKE_VAR(DATETIME, timestamp.second);
            }
        }
        for (size_t index = 0; index < names.size(); ++index)
        {
            values.push_back(std::make_unique<Abstract::INT64>());
            outputs.push_back(values.back().get());
        }
        const auto query = m_sqlConnector->qSelect(sql, inputs, outputs);
        if (!query || !query->isSuccessful() || !query->step())
        {
            LOG_APP->log0(__func__, Mantids30::Runtime::Logs::LogLevel::ERROR,
                          "Failed to read dashboard aggregate '%s': %s", *names.begin(),
                          query ? query->getLastSQLError().c_str() : "Query unavailable");
            return std::nullopt;
        }
        boost::json::object result;
        size_t index = 0;
        for (const auto name : names)
        {
            result[name] = static_cast<uint64_t>(values[index++]->getValue());
        }
        return result;
    };

    // SQLite defaults use a space separator; bound DATETIME values use ISO 8601.
    // Normalize both forms before comparisons. Epoch zero means no expiration;
    // credential rows may also represent no expiration with SQL NULL.
    const auto accounts = readCounts(R"(SELECT COUNT(*),
        COUNT(CASE WHEN isEnabled=0 THEN 1 END),
        COUNT(CASE WHEN isBlocked=1 THEN 1 END),
        COUNT(CASE WHEN isAccountConfirmed=0 THEN 1 END),
        COUNT(CASE WHEN datetime(expiration)<>'1970-01-01 00:00:00' AND datetime(expiration)<=datetime(:now) THEN 1 END),
        COUNT(CASE WHEN isAdmin=1 THEN 1 END),
        COUNT(CASE WHEN datetime(creation)>=datetime(:weekAgo) AND datetime(creation)<=datetime(:now) THEN 1 END),
        COUNT(CASE WHEN NOT EXISTS (SELECT 1 FROM logs.applicationAccess_accountLastLogin l
                                   WHERE l.f_accountUUID=a.accountUUID) THEN 1 END)
        FROM iam.accounts a WHERE a.isDeleted=0 AND a.accountUUID<>'00000000-0000-4000-8000-000000000000')",
        {"total", "disabled", "blocked", "unconfirmed", "expired", "administrators", "newLast7Days", "neverSignedIn"});

    // Join current identities and applications to exclude retained history for deleted records.
    // Active matches the session-history contract: open, with both tokens unexpired.
    const auto sessions = readCounts(R"(SELECT
        COUNT(DISTINCT CASE WHEN datetime(s.accessTokenExpiration)>datetime(:now) THEN s.f_accountUUID END),
        COUNT(CASE WHEN datetime(s.accessTokenExpiration)>datetime(:now) THEN 1 END),
        COUNT(CASE WHEN s.accessTokenExpiration IS NULL OR datetime(s.accessTokenExpiration)<=datetime(:now) THEN 1 END)
        FROM logs.applicationAccess_accountSessions s
        JOIN iam.accounts a ON a.accountUUID=s.f_accountUUID AND a.isDeleted=0
        JOIN iam.applications app ON app.appName=s.f_appName
        WHERE s.logoutDateTime IS NULL AND s.refreshTokenExpiration>=date(:now)
        AND datetime(s.refreshTokenExpiration)>datetime(:now)
        AND a.accountUUID<>'00000000-0000-4000-8000-000000000000')", {"onlineAccounts", "active", "idle"});

    const auto credentials = readCounts(R"(SELECT COUNT(*),
        COUNT(CASE WHEN datetime(c.expiration)<>'1970-01-01 00:00:00' AND datetime(c.expiration)<=datetime(:now) THEN 1 END),
        COUNT(CASE WHEN datetime(c.expiration)>datetime(:now) AND datetime(c.expiration)<=datetime(:soon) THEN 1 END),
        COUNT(CASE WHEN isLocked=1 THEN 1 END),
        COUNT(CASE WHEN mustChange=1 THEN 1 END)
        FROM iam.accountCredentials c JOIN iam.accounts a ON a.accountUUID=c.f_accountUUID AND a.isDeleted=0
        WHERE a.accountUUID<>'00000000-0000-4000-8000-000000000000')",
        {"total", "expired", "expiringSoon", "locked", "mustChange"});

    auto configuration = readCounts(R"(SELECT
        (SELECT COUNT(*) FROM iam.applications),
        (SELECT COUNT(*) FROM iam.authenticationSchemes),
        (SELECT COUNT(*) FROM iam.authenticationSlots),
        (SELECT COUNT(*) FROM iam.authenticationSlots WHERE function=0),
        (SELECT COUNT(*) FROM iam.authenticationSlots WHERE function IN (1,2)),
        (SELECT COUNT(*) FROM iam.authenticationSlots WHERE canSkipWhenExpired=1),
        (SELECT COUNT(*) FROM iam.authenticationSchemes s WHERE NOT EXISTS (
            SELECT 1 FROM iam.authenticationSchemeUsedSlots u JOIN iam.authenticationSlots slot ON slot.slotId=u.f_slotId
            WHERE u.f_schemeId=s.schemeId AND u.optional=0)),
        (SELECT COUNT(*) FROM iam.authenticationSchemes s WHERE NOT EXISTS (
            SELECT 1 FROM iam.authenticationSchemeUsedSlots u JOIN iam.authenticationSlots slot ON slot.slotId=u.f_slotId
            WHERE u.f_schemeId=s.schemeId AND u.optional=0 AND slot.function=5)),
        (SELECT CASE WHEN EXISTS (SELECT 1 FROM iam.defaultAuthScheme d
            JOIN iam.authenticationSchemes s ON s.schemeId=d.f_defaultSchemeId WHERE d.id=1) THEN 0 ELSE 1 END),
        (SELECT COUNT(*) FROM iam.applications a LEFT JOIN iam.applicationsAuthSettings settings ON settings.f_appName=a.appName
            WHERE COALESCE(TRIM(settings.accessTokenSigningKey),'')='' OR COALESCE(TRIM(settings.accessTokenValidationKey),'')=''),
        (SELECT COUNT(*) FROM iam.accounts a WHERE a.isDeleted=0 AND a.isEnabled=1 AND a.isBlocked=0 AND a.isAccountConfirmed=1
            AND (datetime(a.expiration)='1970-01-01 00:00:00' OR datetime(a.expiration)>datetime(:now))
            AND NOT EXISTS (SELECT 1 FROM iam.accountCredentials c WHERE c.f_accountUUID=a.accountUUID)),
        (SELECT COUNT(*) FROM iam.accounts a WHERE a.isDeleted=0 AND a.isAdmin=1 AND a.isEnabled=1 AND a.isBlocked=0 AND a.isAccountConfirmed=1
            AND (datetime(a.expiration)='1970-01-01 00:00:00' OR datetime(a.expiration)>datetime(:now))
            AND NOT EXISTS (SELECT 1 FROM iam.accountCredentials c JOIN iam.authenticationSlots s ON s.slotId=c.f_AuthSlotId
                WHERE c.f_accountUUID=a.accountUUID AND s.function=5 AND c.isLocked=0 AND c.hash<>''
                AND (c.expiration IS NULL OR datetime(c.expiration)='1970-01-01 00:00:00' OR datetime(c.expiration)>datetime(:now)))))",
        {"applications", "schemes", "slots", "plaintextSlots", "unsaltedSlots", "skippableExpiredSlots",
         "schemesWithoutRequiredSlots", "schemesWithoutRequiredTotp", "missingDefaultScheme", "applicationsMissingKeys",
         "accountsWithoutCredentials", "administratorsWithoutTotp"});

    // Status 0 is a completed credential check; 100 and 113 are valid credentials
    // that need renewal. Neither is counted as a failed authentication attempt.
    // Date-only lower bounds retain index range scans for UTC timestamps in either format.
    const auto activity = readCounts(R"(SELECT
        (SELECT COUNT(*) FROM logs.applicationAccess_accountSessions WHERE loginDateTime>=date(:dayAgo)
            AND datetime(loginDateTime)>=datetime(:dayAgo) AND datetime(loginDateTime)<=datetime(:now)),
        (SELECT COUNT(*) FROM logs.authEvents_accountCredentialValidation WHERE logDateTime>=date(:dayAgo)
            AND datetime(logDateTime)>=datetime(:dayAgo) AND datetime(logDateTime)<=datetime(:now) AND logStatus NOT IN (0,100,113)))",
        {"signInsLast24Hours", "failedChecksLast24Hours"});

    if (!accounts || !sessions || !credentials || !configuration || !activity)
    {
        return std::nullopt;
    }

    {
        // Inspect resolved URL values so HTTP origins hidden behind AppVars are still counted.
        Abstract::STRING urlApplication, applicationURL;
        const auto urls = m_sqlConnector->qSelect(
            "SELECT f_appName, loginRedirectURI FROM iam.applicationsWebLoginAllowedRedirectURIs "
            "UNION ALL SELECT f_appName, callbackURI FROM iam.applicationsLoginCallbackURI "
            "UNION ALL SELECT f_appName, originUrl FROM iam.applicationsWebLoginOrigins;",
            {}, {&urlApplication, &applicationURL});
        if (!urls || !urls->isSuccessful())
        {
            return std::nullopt;
        }
        std::set<std::string> applicationsWithHttpUrls;
        while (urls->step())
        {
            if (boost::istarts_with(resolveApplicationURL(applicationURL.getValue()), "http://"))
            {
                applicationsWithHttpUrls.insert(urlApplication.getValue());
            }
        }
        if (!urls->isSuccessful())
        {
            return std::nullopt;
        }
        (*configuration)["applicationsWithHttpUrls"] = static_cast<uint64_t>(applicationsWithHttpUrls.size());
    }

    // Keep the chart bounded to seven calendar days, including zero-activity days.
    std::array<uint64_t, 7> signIns{}, failedChecks{};
    Abstract::INT64 bucket, count;
    /** @brief Aggregate a fixed internal log source into bounded UTC calendar-day buckets. */
    const auto readDaily = [&](const std::string &table, const std::string &column, const std::string &filter, auto &counts) {
        const auto query = m_sqlConnector->qSelect(
            "SELECT CAST((strftime('%s'," + column + ")-strftime('%s',:weekStart))/86400 AS INTEGER), COUNT(*) FROM " + table +
            " WHERE " + column + ">=date(:weekStart) AND datetime(" + column + ")>=datetime(:weekStart) "
            "AND datetime(" + column + ")<=datetime(:now) " + filter + " GROUP BY 1;",
            {{":weekStart", MAKE_VAR(DATETIME, weekStart)}, {":now", MAKE_VAR(DATETIME, now)}}, {&bucket, &count});
        if (!query || !query->isSuccessful())
        {
            LOG_APP->log0(__func__, Mantids30::Runtime::Logs::LogLevel::ERROR, "Failed to read dashboard activity: %s",
                          query ? query->getLastSQLError().c_str() : "Query unavailable");
            return false;
        }
        while (query->step())
        {
            if (bucket.getValue() >= 0 && static_cast<size_t>(bucket.getValue()) < counts.size())
            {
                counts[bucket.getValue()] = count.getValue();
            }
        }
        return query->isSuccessful();
    };
    if (!readDaily("logs.applicationAccess_accountSessions", "loginDateTime", "", signIns) ||
        !readDaily("logs.authEvents_accountCredentialValidation", "logDateTime", "AND logStatus NOT IN (0,100,113)", failedChecks))
    {
        return std::nullopt;
    }
    boost::json::array daily;
    for (size_t index = 0; index < signIns.size(); ++index)
    {
        daily.push_back(boost::json::object{{"date", weekStart + static_cast<time_t>(index) * day},
                                          {"signIns", signIns[index]}, {"failedChecks", failedChecks[index]}});
    }
    return boost::json::object{{"generatedAt", now}, {"accounts", *accounts}, {"sessions", *sessions},
                               {"credentials", *credentials}, {"configuration", *configuration}, {"activity", *activity}, {"daily", daily}};
}
