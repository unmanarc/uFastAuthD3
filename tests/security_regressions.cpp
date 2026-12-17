#include "IdentityManager/identitymanager_db.h"
#include "IdentityManager/accountimage.h"
#include "Web/LoginPortal/loginportal_endpoints.h"
#include "Web/LoginPortal/registrationpolicy.h"
#include <Mantids30/Core/Helpers/totp.h>
#include <thread>
#include <atomic>
#include <chrono>
#include "Web/SessionAuthHandler/websessionauthhandler_endpoints.h"
#include "Web/UserPortal/userportal_endpoints.h"
#include "Web/AppSync/appsync_endpoints.h"
#include "Web/AdminPortal/adminportal_endpoints_applications.h"
#include "Web/AdminPortal/adminportal_endpoints.h"
#include "globals.h"

#include <Mantids30/DB/SQLite3/sqlconnector_sqlite3.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <Mantids30/Core/Memory/a_uint32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_var.h>
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <filesystem>
#include <fstream>
#include <boost/property_tree/info_parser.hpp>
#include <sys/stat.h>

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using JWT = DataFormat::JWT;
using ClientDetails = IdentityManager::ClientDetails;

/** @brief Application-specific validator used by the session handler engine. */
bool JWTDynamicTokenValidatorFunction(const std::string &, std::string_view, JWT::Token *);

/** @brief Keep assertions active in release builds and identify the failing behavior. */
static void require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

/** @brief An in-memory application fixture with real endpoint dispatch and signing. */
struct Fixture
{
    DB::SQLite3::SQLConnector_SQLite3 sql;
    IdentityManager_DB *identity = nullptr;
    ClientDetails client;
    std::shared_ptr<Endpoints> endpoints = std::make_shared<Endpoints>();
    std::shared_ptr<JWT> jwt = std::make_shared<JWT>(JWT::Algorithm::HS256);

    /** @brief Create independent databases, optionally starting with the legacy accounts schema. */
    Fixture(bool legacyAccounts = false)
    {
        Globals::appLog = std::make_shared<Runtime::Logs::AppLog>();
        jwt->setSharedSecret("regression-test-signing-key");
        require(sql.connectInMemory() && sql.attach(":memory:", "iam") && sql.attach(":memory:", "logs"), "Open databases");
        if (legacyAccounts)
        {
            exec("CREATE TABLE iam.accounts(accountUUID CHAR(36) NOT NULL PRIMARY KEY, "
                 "creation DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, creator CHAR(36), expiration DATETIME NOT NULL, "
                 "isAdmin BOOLEAN NOT NULL, isEnabled BOOLEAN NOT NULL, isBlocked BOOLEAN NOT NULL, isAccountConfirmed BOOLEAN NOT NULL)");
            exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) "
                 "VALUES('legacy-uuid','9999-12-31 23:59:59',0,1,0,1)");
        }
        // Runtime collectors are process services; this single fixture lives until process exit.
        identity = new IdentityManager_DB(&sql);
        Globals::setIdentityManager(identity);
        require(identity->initializeDatabase(), "Initialize schema");
        exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) VALUES('user-uuid','9999-12-31 23:59:59',0,1,0,1)");
        require(identity->accounts->createAccountDetailFieldGroup(client, "user-uuid", "Test fields"), "Create fixture field group");
        exec("INSERT INTO iam.accountDetailFields(fieldName,fieldDescription,isLoginIdentifier,orderPriority,f_groupName) VALUES('USERNAME','Login',1,0,'Test fields')");
        exec("INSERT INTO iam.accountDetailValues(f_accountUUID,f_fieldName,value) VALUES('user-uuid','USERNAME','alice')");
        for (const std::string app : {"A", "B", IAM_LOGINPORTAL_APPNAME})
        {
            exec("INSERT INTO iam.applications(appName,f_appCreatorAccountUUID,appDescription,apiKey) VALUES('" + app + "','user-uuid','Test','" + app + "')");
            require(identity->applications->updateApplicationAPIKey(client, "user-uuid", app, app), "Application API key encoding");
            exec("INSERT INTO iam.applicationsAuthSettings(f_appName) VALUES('" + app + "')");
            require(identity->applications->setWebLoginJWTSigningKeyForApplication(client, "user-uuid", app, "regression-test-signing-key"), "Signing key");
            require(identity->applications->setWebLoginJWTValidationKeyForApplication(client, "user-uuid", app, "regression-test-signing-key"), "Validation key");
            exec("INSERT INTO iam.applicationAccounts(f_accountUUID,f_appName) VALUES('user-uuid','" + app + "')");
        }
        exec("INSERT INTO iam.authenticationSlots(slotId,description,function,strengthJSONValidator) VALUES(1,'Password',1,'{}'),(2,'Second factor',1,'{}')");
        exec("INSERT INTO iam.authenticationSchemes(schemeId,description) VALUES(1,'Password')");
        exec("INSERT INTO iam.authenticationSchemeUsedSlots(f_schemeId,f_slotId,orderPriority,optional) VALUES(1,1,0,0)");
        exec("INSERT INTO iam.applicationActivities(f_appName,activityName,description,defaultSchemeId) VALUES('IAM_LOGINPORTAL','LOGIN','Login',1)");
        exec("INSERT INTO iam.applicationActivitiesAuthSchemes(f_appName,f_activityName,f_schemeId) VALUES('IAM_LOGINPORTAL','LOGIN',1)");
        setCredential(1, false);
        setCredential(2, false);
        LoginPortal_Endpoints::addEndpoints(endpoints);
    }

    /** @brief Execute fixture SQL and surface query failures immediately. */
    void exec(const std::string &statement)
    {
        require(sql.qExecuteEx(statement), statement);
    }

    /** @brief Store a real credential with an optional mandatory reset. */
    void setCredential(uint32_t slot, bool mustChange)
    {
        auto credential = identity->authController->createNewCredential(slot, "secret", mustChange);
        require(identity->authController->changeAccountCredential(client, "user-uuid", "user-uuid", credential, slot), "Store credential");
    }

    /** @brief Invoke a registered public endpoint with explicit JSON arguments. */
    APIReturn call(Method method, const std::string &name, boost::json::value input, const std::string &bearer = "", const std::string &ip = "")
    {
        HTTPv1_Base::Request http;
        if (!ip.empty())
        {
            http.networkClientInfo.setClientInformation(ip, true, "");
        }
        http.requestLine.setHTTPMethod(MethodToString(method));
        if (!bearer.empty())
        {
            http.headers.add("Authorization", "Bearer " + bearer);
        }
        RequestContext request;
        request.clientRequest = &http;
        request.explicitInputJSON = &input;
        request.jwtSigner = jwt;
        request.jwtValidator = jwt;
        APIReturn response;
        require(endpoints->handleEndpoint(method, name, request, {}, false, {}, &response) == Endpoints::HandleResult::SUCCESS, "Dispatch " + name);
        return response;
    }

    /** @brief Begin or continue password authentication with the same browser contract. */
    APIReturn authorize(uint32_t slot = 1, const std::string &bearer = "")
    {
        return call(Method::_POST, "authorize", boost::json::object{
            {"accountName", "alice"}, {"app", "A"}, {"schemeId", 1},
            {"currentSlotId", slot}, {"password", "secret"}}, bearer);
    }

    /** @brief Replace a factor using a signed intermediate login token. */
    APIReturn change(uint32_t slot, const std::string &bearer)
    {
        return call(Method::_PUT, "changeCredential", boost::json::object{
            {"slotId", slot}, {"newCredential", boost::json::object{
                {"hash", Core::Helpers::Crypto::calcSHA256("secret")},
                {"mustChange", false}, {"slotDetails", boost::json::object{{"passwordFunction", 1}}}}}}, bearer);
    }

    /** @brief Read an intermediate token returned by an endpoint. */
    static std::string transient(APIReturn &response)
    {
        return std::string(DataFormat::JSON::ASSTRING(*response.responseJSON(), "transientToken", ""));
    }

    /** @brief Check for a usable SSO cookie rather than a cookie deletion instruction. */
    static bool hasLoginCookie(const APIReturn &response)
    {
        const auto cookie = response.cookiesMap.find("LPToken");
        return cookie != response.cookiesMap.end() && !cookie->second.value.empty();
    }
};

/** @brief Enforce configured login validators before scheme discovery and direct authentication. */
static void testLoginIdentifierValidation(Fixture &f)
{
    f.exec("SAVEPOINT login_identifier_validation");
    f.exec(R"(UPDATE iam.accountDetailFields SET jsonExtendedAttribs='{"behavior":{"regexpValidator":"[A-Za-z0-9_]+"}}' WHERE fieldName='USERNAME')");
    auto settings = f.call(Method::_GET, "getApplicationLoginPublicData", boost::json::object{{"app", "A"}});
    require(settings.responseJSON()->as_object().at("loginIdentifierPatterns") == boost::json::array{"[A-Za-z0-9_]+"},
        "Public login settings lost the configured identifier validator");
    require(f.identity->accounts->getAccountUUIDByAccountName("alice") == "user-uuid", "Valid username lookup failed");

    for (const std::string name : {"", "alice!", " alice", "alice smith", "alice\n", "áléx", "<img src=x onerror=alert(1)>"})
    {
        for (const std::string endpoint : {"preAuthorize", "authorize", "embedToken"})
        {
            auto response = f.call(Method::_POST, endpoint, boost::json::object{
                {"accountName", name}, {"app", "A"}, {"activity", "LOGIN"}, {"schemeId", 1},
                {"currentSlotId", 1}, {"password", "secret"},
                {"credentials", boost::json::array{boost::json::object{{"slotId", 1}, {"value", "secret"}}}}});
            require(response.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST && !Fixture::hasLoginCookie(response),
                "Invalid identifier advanced through " + endpoint);
            require(!response.responseJSON()->as_object().contains("availableSchemes") && Fixture::transient(response).empty(),
                "Invalid identifier obtained continuation state");
        }
    }
    // Continuation tokens must also satisfy the current rules, regardless of request-body overrides.
    JWT::Token transient;
    transient.setExpirationTime(time(nullptr) + 60);
    transient.setClaim("type", "transient");
    transient.setClaim("accountName", "alice!");
    transient.setClaim("app", "A");
    transient.setClaim("schemeId", 1);
    transient.setClaim("currentSlotId", 1);
    require(f.call(Method::_POST, "authorize", boost::json::object{
        {"accountName", "alice"}, {"password", "secret"}}, f.jwt->signFromToken(transient, false)).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
        "Signed continuation bypassed the current login validator");

    // Valid syntax must not reveal whether an account exists.
    for (const std::string name : {"alice", "Unknown_user123"})
    {
        require(!f.call(Method::_POST, "preAuthorize", boost::json::object{
            {"accountName", name}, {"app", "A"}, {"activity", "LOGIN"}}).hasError(), "Valid login syntax rejected");
    }
    f.exec(R"(UPDATE iam.accountDetailFields SET jsonExtendedAttribs='{"behavior":{"regexpValidator":"["}}' WHERE fieldName='USERNAME')");
    require(f.call(Method::_POST, "preAuthorize", boost::json::object{
        {"accountName", "alice"}, {"app", "A"}, {"activity", "LOGIN"}}).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
        "Broken login regex did not fail closed");

    f.exec(R"(UPDATE iam.accountDetailFields SET jsonExtendedAttribs='{"behavior":{"regexpValidator":"[A-Za-z0-9_]+"}}' WHERE fieldName='USERNAME')");
    AccountDetailField email;
    email.groupName = "Test fields";
    email.fieldType = "EMAIL";
    email.isLoginIdentifier = true;
    email.isUnique = true;
    email.extendedAttributes = boost::json::object{{"behavior", boost::json::object{{"regexpValidator", "[A-Za-z0-9_]+@[A-Za-z0-9.]+"}}}};
    require(f.identity->accounts->createAccountDetailField(f.client, "user-uuid", "LOGIN_EMAIL", email), "Create alternate login field");
    f.exec("INSERT INTO iam.accountDetailValues(f_accountUUID,f_fieldName,value) VALUES('user-uuid','LOGIN_EMAIL','alice@example.test')");
    require(f.identity->accounts->isValidLoginIdentifier("alice@example.test") &&
        f.identity->accounts->getAccountUUIDByAccountName("alice@example.test") == "user-uuid", "Alternate login validator was ignored");

    // A permissive alternate identifier cannot loosen validation for a stored username.
    f.exec("UPDATE iam.accountDetailFields SET jsonExtendedAttribs=NULL WHERE fieldName='LOGIN_EMAIL'");
    f.exec("UPDATE iam.accountDetailValues SET value='alice!' WHERE f_fieldName='USERNAME'");
    require(f.identity->accounts->isValidLoginIdentifier("alice!") && !f.identity->accounts->getAccountUUIDByAccountName("alice!"),
        "Another field's permissive validator bypassed username validation");
    auto rejected = f.call(Method::_POST, "authorize", boost::json::object{
        {"accountName", "alice!"}, {"app", "A"}, {"schemeId", 1}, {"currentSlotId", 1}, {"password", "secret"}});
    require(rejected.hasError() && !Fixture::hasLoginCookie(rejected), "Invalid stored username authenticated through an alternate rule");
    f.exec("ROLLBACK TO login_identifier_validation");
    f.exec("RELEASE login_identifier_validation");
}

/** @brief Verify application isolation, rollback, expiration and login continuation. */
static void testAccountsAndAuthentication(Fixture &f)
{
    f.exec("INSERT INTO iam.applicationScopes(f_appName,scopeId) VALUES('A','CONFIG_WRITE')");
    f.exec("INSERT INTO iam.applicationScopeAccounts(f_appName,f_scopeId,f_accountUUID) VALUES('A','CONFIG_WRITE','user-uuid')");
    require(f.identity->applicationScopes->getAccountUsableApplicationScopes("B", "user-uuid").empty(), "Scope crossed application boundary");
    require(f.identity->applicationScopes->getAccountUsableApplicationScopes("A", "user-uuid").size() == 1, "Own scope lost");
    require(f.identity->accounts->extendInactivity("user-uuid", time(nullptr) + 3600), "Inactivity extension reports failure");
    require(f.identity->authController->getAccountLastAccess("user-uuid").inactivityExtensionUntil.has_value(), "Extension not persisted");
    require(!f.identity->authController->createNewCredential(1, "secret", false).isExpired(), "Non-expiring credential expired");

    const std::list<AuthenticationSchemeUsedSlot> invalid{
        AuthenticationSchemeUsedSlot(2, 0, false), AuthenticationSchemeUsedSlot(99999, 1, false)};
    require(!f.identity->authController->updateAuthenticationSlotUsedByScheme(f.client, "user-uuid", 1, invalid), "Invalid scheme update accepted");
    const auto unchanged = f.identity->authController->listAuthenticationSlotsUsedByScheme(1);
    require(unchanged.size() == 1 && unchanged.front().slotId == 1, "Failed update destroyed existing factors");

    f.setCredential(1, true);
    auto pending = f.authorize();
    require(!pending.hasError() && !Fixture::hasLoginCookie(pending), "Mandatory change issued a login cookie");
    require(DataFormat::JSON::ASBOOL(*pending.responseJSON(), "mustChangeCredential", false), "Missing mandatory change response");
    auto changed = f.change(1, Fixture::transient(pending));
    require(!changed.hasError() && Fixture::hasLoginCookie(changed), "Successful change did not finish login");
    JWT::Token login;
    require(f.jwt->verify(changed.cookiesMap.at("LPToken").value, &login), "Invalid SSO token after change");
    require(DataFormat::JSON::toUInt32Set(login.getClaim("slotIds")) == std::set<uint32_t>{1}, "SSO includes an unverified factor");
    auto invalidChange = f.change(1, "");
    require(invalidChange.hasError(), "Unsigned change accepted");
    auto wrongType = login;
    wrongType.setClaim("authenticatedSlots", boost::json::array{1});
    require(f.change(1, f.jwt->signFromToken(wrongType, false)).hasError(), "Access token accepted as a transient token");

    // A pending reset must survive advancing through another factor.
    f.exec("INSERT INTO iam.authenticationSchemeUsedSlots(f_schemeId,f_slotId,orderPriority,optional) VALUES(1,2,1,0)");
    f.setCredential(1, true);
    pending = f.authorize();
    auto second = f.authorize(2, Fixture::transient(pending));
    require(!second.hasError() && !Fixture::hasLoginCookie(second), "Second factor bypassed pending reset");
    changed = f.change(1, Fixture::transient(second));
    require(!changed.hasError() && Fixture::hasLoginCookie(changed), "Pending reset could not finish after second factor");

    // The normal UI changes the first credential before moving to the next factor.
    f.setCredential(1, true);
    pending = f.authorize();
    changed = f.change(1, Fixture::transient(pending));
    require(!changed.hasError() && !Fixture::hasLoginCookie(changed), "Credential change skipped second factor");
    second = f.authorize(2, Fixture::transient(changed));
    require(!second.hasError() && Fixture::hasLoginCookie(second), "Normal multi-factor continuation failed");
}

/** @brief Exercise the session renewal endpoint using a signed refresh cookie. */
static APIReturn refresh(Fixture &f, const std::string &signedToken)
{
    HTTPv1_Base::Request http;
    http.headers.add("x-api-key", "A");
    http.headers.add("Cookie", "RefreshToken=" + signedToken);
    RequestContext request;
    request.clientRequest = &http;
    return WebSessionAuthHandler_Endpoints::refreshAccessToken(nullptr, request, f.client);
}

/** @brief Verify that valid signatures cannot revive closed or unauthorized sessions. */
static void testSessions(Fixture &f)
{
    JWT::Token token;
    token.setSubject("user-uuid");
    token.setJwtId("session-one");
    token.setIssuedAt(time(nullptr));
    token.setExpirationTime(time(nullptr) + 3600);
    token.setClaim("app", "A");
    token.setClaim("type", "refresher");
    token.setClaim("slotIds", boost::json::array{1});
    const std::string signedToken = f.jwt->signFromToken(token, false);
    require(refresh(f, signedToken).hasError(), "Unknown refresh session accepted");
    f.identity->authController->insertApplicationAccountAccessAuthLog("user-uuid", "A", 1, f.client, "session-one", "access-one", time(nullptr) + 300, time(nullptr) + 3600);
    require(!refresh(f, signedToken).hasError(), "Valid live session rejected");

    f.exec("UPDATE iam.accounts SET isBlocked=1 WHERE accountUUID='user-uuid'");
    require(refresh(f, signedToken).hasError(), "Blocked account renewed session");
    f.exec("UPDATE iam.accounts SET isBlocked=0,isEnabled=0 WHERE accountUUID='user-uuid'");
    require(refresh(f, signedToken).hasError(), "Disabled account renewed session");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    f.exec("DELETE FROM iam.applicationAccounts WHERE f_accountUUID='user-uuid' AND f_appName='A'");
    require(refresh(f, signedToken).hasError(), "Removed application member renewed session");
    f.exec("INSERT INTO iam.applicationAccounts(f_accountUUID,f_appName) VALUES('user-uuid','A')");

    // Forged display cookies must not choose which session logout revokes.
    HTTPv1_Base::Request http;
    http.headers.add("x-api-key", "A");
    http.headers.add("Cookie", "RefreshToken=" + signedToken + "; RefreshTokenId=forged; SessionPublicData=forged");
    RequestContext request;
    request.clientRequest = &http;
    auto logout = WebSessionAuthHandler_Endpoints::appLogout(nullptr, request, f.client);
    require(!logout.hasError(), "Signed-cookie logout failed");
    require(refresh(f, signedToken).hasError(), "Logged-out refresh token still usable");
}

/** @brief Keep dashboard counts, history states and paginated filters consistent and account-scoped. */
static void testSessionHistory(Fixture &f)
{
    f.exec("DELETE FROM logs.applicationAccess_accountSessions");
    const auto now = time(nullptr);
    const std::map<std::string, std::string> expected{
        {"active", "active"}, {"idle", "idle"}, {"expired", "expired"},
        {"logout", "closed"}, {"revoked", "closed"}, {"collected", "expired"},
        {"missing-refresh", "expired"}, {"access-boundary", "idle"}, {"refresh-boundary", "expired"}};
    for (const auto &entry : expected)
    {
        f.identity->authController->insertApplicationAccountAccessAuthLog(
            "user-uuid", entry.first == "idle" ? "B" : "A", 1, f.client,
            entry.first, "access", now + 3600, now + 7200);
    }
    f.identity->authController->insertApplicationAccountAccessAuthLog(
        "other-user", "A", 1, f.client, "other-user-session", "access", now + 3600, now + 7200);
    f.exec("UPDATE logs.applicationAccess_accountSessions SET accessTokenExpiration='2000-01-01 00:00:00' WHERE refresherTokenId='idle'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET refreshTokenExpiration='2000-01-01 00:00:00' WHERE refresherTokenId='expired'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET logoutDateTime=CURRENT_TIMESTAMP,logoutReason=3 WHERE refresherTokenId='logout'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET logoutDateTime=CURRENT_TIMESTAMP,logoutReason=4 WHERE refresherTokenId='revoked'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET logoutDateTime=CURRENT_TIMESTAMP,logoutReason=2 WHERE refresherTokenId='collected'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET f_appName='missing-app' WHERE refresherTokenId='collected'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET refreshTokenExpiration=NULL WHERE refresherTokenId='missing-refresh'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET accessTokenExpiration=CURRENT_TIMESTAMP WHERE refresherTokenId='access-boundary'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET refreshTokenExpiration=CURRENT_TIMESTAMP WHERE refresherTokenId='refresh-boundary'");

    require(f.identity->authController->getAccountActiveSessionsCount("user-uuid") == 1, "Dashboard counted idle or closed sessions");
    const auto history = f.identity->authController->searchAccountSessions("user-uuid", boost::json::object{});
    require(DataFormat::JSON::ASUINT64(history, "recordsTotal", 0) == expected.size(), "Total count leaked another account's history");
    require(history.as_object().at("data").as_array().size() == expected.size(), "History lost sessions");
    for (const auto &row : history.as_object().at("data").as_array())
    {
        const std::string id(DataFormat::JSON::ASSTRING(row, "refresherTokenId", ""));
        require(DataFormat::JSON::ASSTRING(row, "sessionStatus", "") == expected.at(id), "Incorrect session status: " + id);
        require(DataFormat::JSON::ASBOOL(row, "isActive", false) == (expected.at(id) == "active"), "Legacy active flag disagrees with status");
        if (id == "collected")
        {
            require(DataFormat::JSON::ASSTRING(row, "f_appName", "") == "missing-app" && row.as_object().at("icon").is_null(),
                "Session history lost an absent application's row or icon fallback");
        }
        if (id == "active" || id == "idle")
        {
            require(row.as_object().at("logoutDateTime").is_null(), "Open session has a synthetic logout date");
        }
    }

    const std::map<std::string, uint64_t> counts{{"all", 9}, {"open", 3}, {"active", 1}, {"idle", 2}, {"closed", 6}, {"expired", 4}};
    for (const auto &entry : counts)
    {
        const auto filtered = f.identity->authController->searchAccountSessions("user-uuid", boost::json::object{
            {"sessionStatus", entry.first}, {"draw", 7}, {"length", 1}, {"start", entry.second > 1 ? 1 : 0}});
        require(DataFormat::JSON::ASUINT64(filtered, "recordsFiltered", 0) == entry.second, "Incorrect filtered count: " + entry.first);
        require(DataFormat::JSON::ASUINT64(filtered, "recordsTotal", 0) == expected.size(), "Status filter changed account total");
        require(DataFormat::JSON::ASUINT(filtered, "draw", 0) == 7, "History lost DataTables draw");
        require(filtered.as_object().at("data").as_array().size() == 1, "Status filter broke pagination");
        const auto status = DataFormat::JSON::ASSTRING(filtered.as_object().at("data").as_array().front(), "sessionStatus", "");
        require(entry.first == "all" || status == entry.first
                    || (entry.first == "open" && (status == "active" || status == "idle"))
                    || (entry.first == "closed" && status == "expired"), "Filter returned an unrelated state");
    }
    boost::json::value input = boost::json::object{
        {"sessionStatus", "idle"}, {"search", boost::json::object{{"value", "B"}}}};
    const auto searched = f.identity->authController->searchAccountSessions("user-uuid", input);
    require(DataFormat::JSON::ASUINT64(searched, "recordsFiltered", 0) == 1, "Text and status filters were not combined");

    // Verify the portal API uses the same count and rejects malformed status filters.
    RequestContext request;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    request.jwtToken = &actor;
    request.inputJSON = &input;
    auto dashboard = UserPortal_Endpoints::getDashboardData(nullptr, request, f.client);
    require(DataFormat::JSON::ASUINT(*dashboard.responseJSON(), "activeSessionsCount", 0) == 1, "Portal dashboard count disagrees with history");
    require(!UserPortal_Endpoints::searchAccountSessions(nullptr, request, f.client).hasError(), "Portal rejected a valid filter");
    for (const boost::json::value invalid : {boost::json::value("unknown"), boost::json::value(42), boost::json::value(nullptr)})
    {
        input.as_object()["sessionStatus"] = invalid;
        require(UserPortal_Endpoints::searchAccountSessions(nullptr, request, f.client).hasError(), "Portal accepted a malformed status filter");
    }
    f.identity->authController->markExpiredAuthLogSessions();
    const auto expired = f.identity->authController->searchAccountSessions("user-uuid", boost::json::object{{"sessionStatus", "expired"}});
    require(DataFormat::JSON::ASUINT64(expired, "recordsFiltered", 0) == 4, "Cleanup changed the visible expiration state");
}

/** @brief Keep last-login client metadata tied to the same account, application and login event. */
static void testLastLoginDetails(Fixture &f)
{
    const auto now = time(nullptr);
    ClientDetails client = f.client;
    client.ipAddress = "192.0.2.10";
    client.userAgent = "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36";
    f.identity->authController->insertApplicationAccountAccessAuthLog("user-uuid", "B", 1, client, "metadata-first", "access", now + 300, now + 600);
    client.ipAddress = "2001:db8::10";
    client.userAgent = "Mozilla/5.0 Firefox/132.0";
    f.identity->authController->insertApplicationAccountAccessAuthLog("user-uuid", "B", 1, client, "metadata-last", "access", now + 300, now + 600);
    client.ipAddress = "192.0.2.99";
    client.userAgent = "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0";
    f.identity->authController->insertApplicationAccountAccessAuthLog("user-uuid", "A", 1, client, "metadata-other-app", "access", now + 300, now + 600);
    f.identity->authController->insertApplicationAccountAccessAuthLog("other-user", "B", 1, client, "metadata-other-user", "access", now + 300, now + 600);
    // Force equal timestamps to exercise account/application isolation and deterministic tie handling.
    f.exec("UPDATE logs.applicationAccess_accountSessions SET loginDateTime='2026-01-02 03:04:05' WHERE refresherTokenId LIKE 'metadata-%'");
    f.exec("UPDATE logs.applicationAccess_accountLastLogin SET lastLogin='2026-01-01 03:04:05' WHERE f_accountUUID='user-uuid'");
    f.exec("UPDATE logs.applicationAccess_accountLastLogin SET lastLogin='2026-01-02 03:04:05' WHERE f_accountUUID='user-uuid' AND f_appName='B'");
    const auto last = f.identity->authController->getAccountLastAccess("user-uuid");
    require(last.lastAccess && last.lastAccess->ipAddress == "2001:db8::10" && last.lastAccess->userAgent == "Mozilla/5.0 Firefox/132.0", "Last login used another event's client details");

    RequestContext request;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    request.jwtToken = &actor;
    auto response = UserPortal_Endpoints::getLastLogin(nullptr, request, f.client);
    require(DataFormat::JSON::ASSTRING(*response.responseJSON(), "loginIP", "") == "2001:db8::10", "Last login API lost source IP");
    require(DataFormat::JSON::ASSTRING(*response.responseJSON(), "loginUserAgent", "") == "Mozilla/5.0 Firefox/132.0", "Last login API lost User-Agent");
    auto dashboard = UserPortal_Endpoints::getDashboardData(nullptr, request, f.client);
    require(dashboard.responseJSON()->as_object().at("lastLogin") == *response.responseJSON(), "Dashboard and last login API disagree");

    f.exec("DELETE FROM logs.applicationAccess_accountSessions WHERE refresherTokenId IN ('metadata-first','metadata-last')");
    const auto retained = f.identity->authController->getAccountLastAccess("user-uuid");
    require(retained.lastAccess && retained.lastAccess->time == last.lastAccess->time && retained.lastAccess->ipAddress.empty()
                && retained.lastAccess->userAgent.empty(), "Missing history fabricated client details or lost the login timestamp");
    actor.setSubject("never-logged-in");
    response = UserPortal_Endpoints::getLastLogin(nullptr, request, f.client);
    require(response.responseJSON()->as_object().at("timestamp").is_null()
                && response.responseJSON()->as_object().at("loginIP").is_null()
                && response.responseJSON()->as_object().at("loginUserAgent").is_null(), "Unknown account received login metadata");
}

/** @brief Verify embedded tokens use the resolved UUID and reject restricted factors. */
static void testEmbeddedLogin(Fixture &f)
{
    f.exec("DELETE FROM iam.authenticationSchemeUsedSlots WHERE f_schemeId=1 AND f_slotId=2");
    f.setCredential(1, false);
    const boost::json::value input = boost::json::object{
        {"accountName", "alice"}, {"app", "A"}, {"schemeId", 1},
        {"credentials", boost::json::array{boost::json::object{{"slotId", 1}, {"value", "secret"}}}}};
    auto response = f.call(Method::_POST, "embedToken", input);
    require(!response.hasError(), "Embedded login failed");
    JWT::Token access;
    require(f.jwt->verify(std::string(DataFormat::JSON::ASSTRING(*response.responseJSON(), "accessToken", "")), &access), "Embedded token already expired or invalid");
    require(access.getSubject() == "user-uuid", "Embedded token subject contains the login alias");

    f.setCredential(1, true);
    require(f.call(Method::_POST, "embedToken", input).hasError(), "Embedded login bypassed mandatory reset");
    f.exec("UPDATE iam.authenticationSlots SET canSkipWhenExpired=1 WHERE slotId=1");
    f.exec("UPDATE iam.accountCredentials SET expiration='2000-01-01 00:00:00' WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=1");
    require(f.call(Method::_POST, "embedToken", input).hasError(), "Skippable expiration bypassed explicit reset");
    f.exec("UPDATE iam.accountCredentials SET mustChange=0 WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=1");
    require(!f.call(Method::_POST, "embedToken", input).hasError(), "Explicitly skippable expiration rejected");
    f.exec("UPDATE iam.authenticationSlots SET canSkipWhenExpired=0 WHERE slotId=1");
    require(f.call(Method::_POST, "embedToken", input).hasError(), "Embedded login bypassed non-skippable expiration");
    f.setCredential(1, false);

    f.exec("UPDATE iam.applicationsAuthSettings SET accessTokenValidationKey=NULL WHERE f_appName='B'");
    require(!JWTDynamicTokenValidatorFunction("invalid-token", "B", &access), "Missing JWT validator did not reject safely");

    HTTPv1_Base::Request http;
    http.content.setContainerType(Content::ContainerType::URL);
    http.headers.add("x-api-key", "B");
    RequestContext request;
    request.clientRequest = &http;
    require(WebSessionAuthHandler_Endpoints::callback(nullptr, request, f.client).hasError(), "Callback accepted missing validator");
}

/** @brief Expose application endpoints for isolated API contract checks. */
struct ApplicationEndpoints : AdminPortal_Endpoints_Applications
{
    using AdminPortal_Endpoints_Applications::updateApplicationBranding;
    using AdminPortal_Endpoints_Applications::getApplicationInfo;
    using AdminPortal_Endpoints_Applications::addEndpoints_Applications;
};

/** @brief Verify application search filters rows and preserves counts, ordering and pagination. */
static void testApplicationDirectory(Fixture &f)
{
    auto endpoints = std::make_shared<Endpoints>();
    ApplicationEndpoints::addEndpoints_Applications(endpoints);
    // Exercise the browser's encoded GET query through real endpoint dispatch,
    // without explicitInputJSON bypassing HTTP argument decoding.
    const auto search = [&](const boost::json::object &arguments) {
        HTTPv1_Base::Request http;
        const std::string requestLine = "GET /api/v1/searchApplications?" +
            Core::Helpers::Encoders::toURL(boost::json::serialize(arguments)) + " HTTP/1.1\r\n";
        require(http.requestLine.writeIntoSubParser(requestLine.data(), requestLine.size()).has_value(),
                "Parse application search request line");
        RequestContext request;
        request.clientRequest = &http;
        Server::WebRESTFul::Security::ReceivedAuth authenticated;
        authenticated.hasVerifiedJWTAccessTokenCookie = true;
        APIReturn response;
        require(endpoints->handleEndpoint(Method::_GET, "searchApplications", request, {"APP_READ"}, false,
                    authenticated, &response) == Endpoints::HandleResult::SUCCESS && !response.hasError(),
                "Dispatch application directory GET query");
        return *response.responseJSON();
    };
    boost::json::object filters{
        {"draw", 7}, {"start", 0}, {"length", 10},
        {"columns", boost::json::array{boost::json::object{{"data", "appName"}},
                                        boost::json::object{{"data", "registeredAccounts"}}}},
        {"order", boost::json::array{boost::json::object{{"column", 0}, {"dir", "asc"}}}},
        {"search", boost::json::object{{"value", ""}}}
    };
    const auto baseline = search(filters);
    const auto total = DataFormat::JSON::ASUINT64(baseline, "recordsTotal", 0) + 2;
    f.exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) "
           "VALUES('search-owner','9999-12-31 23:59:59',0,1,0,1)");
    f.exec("INSERT INTO iam.applications(appName,f_appCreatorAccountUUID,appDescription,apiKey) VALUES"
           "('DirectoryAlpha','search-owner','Unique description needle','directory-alpha'),"
           "('DirectoryBeta','search-owner','Other description','directory-beta')");
    f.exec("INSERT INTO iam.applicationAccounts(f_accountUUID,f_appName) VALUES('user-uuid','DirectoryAlpha')");

    // Include applications without enrolled accounts and retain the unfiltered total.
    for (const std::string term : {"Directory", "search-owner", "description"})
    {
        filters["search"] = boost::json::object{{"value", term}};
        const auto result = search(filters);
        const auto &rows = result.as_object().at("data").as_array();
        require(rows.size() == 2 && DataFormat::JSON::ASUINT64(result, "recordsFiltered", 0) == 2,
                "Application search did not filter by " + term);
        require(DataFormat::JSON::ASUINT64(result, "recordsTotal", 0) == total, "Application search changed the total");
        require(DataFormat::JSON::ASUINT64(result, "draw", 0) == 7, "Application search lost the draw counter");
        require(DataFormat::JSON::ASSTRING(rows[0], "appName", "") == "DirectoryAlpha" &&
                    DataFormat::JSON::ASSTRING(rows[1], "appName", "") == "DirectoryBeta", "Application name ordering failed");
        require(DataFormat::JSON::ASUINT64(rows[0], "registeredAccounts", 0) == 1 &&
                    DataFormat::JSON::ASUINT64(rows[1], "registeredAccounts", 99) == 0, "Search changed enrolled-account counts");
    }

    filters["search"] = boost::json::object{{"value", "needle"}};
    const auto description = search(filters);
    require(DataFormat::JSON::ASUINT64(description, "recordsFiltered", 0) == 1 &&
                description.as_object().at("data").as_array().size() == 1, "Description search failed");
    filters["search"] = boost::json::object{{"value", "missing-directory-application"}};
    const auto missing = search(filters);
    require(DataFormat::JSON::ASUINT64(missing, "recordsFiltered", 99) == 0 &&
                missing.as_object().at("data").as_array().empty(), "Unmatched search returned applications");

    filters["search"] = boost::json::object{{"value", "Directory"}};
    filters["order"] = boost::json::array{boost::json::object{{"column", 1}, {"dir", "desc"}}};
    filters["length"] = 1;
    filters["start"] = 1;
    const auto page = search(filters);
    const auto &rows = page.as_object().at("data").as_array();
    require(rows.size() == 1 && DataFormat::JSON::ASSTRING(rows[0], "appName", "") == "DirectoryBeta" &&
                DataFormat::JSON::ASUINT64(page, "recordsFiltered", 0) == 2, "Filtered ordering or pagination failed");

    // Restore the shared fixture for subsequent endpoint checks.
    f.exec("DELETE FROM iam.applicationAccounts WHERE f_appName='DirectoryAlpha'");
    f.exec("DELETE FROM iam.applications WHERE f_appCreatorAccountUUID='search-owner'");
    f.exec("DELETE FROM iam.accounts WHERE accountUUID='search-owner'");
}

/** @brief Exercise nullable images through storage, admin, public login and authenticated AppSync. */
static void testApplicationBranding(Fixture &f)
{
    const std::string png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL1sAAAAASUVORK5CYII=";
    ApplicationBranding images;
    require(!images.fromJSON(boost::json::object{{"icon", png}, {"logo", png}}), "Valid images rejected");
    require(f.identity->applications->updateApplicationBranding(f.client, "user-uuid", "A", images), "Store branding");
    auto stored = f.identity->applications->getApplicationBranding("A");
    require(stored && stored->icon == png && stored->logo == png, "Binary image round trip");
    require(f.identity->applications->getApplicationBranding("B")->toJSON().at("icon").is_null(), "Branding crossed application boundary");
    require(!f.identity->applications->getApplicationBranding("missing"), "Missing application found");
    require(f.sql.qSelectSingleRow("SELECT 1 FROM iam.applications WHERE appName='A' AND typeof(appIcon)='blob' AND typeof(appLogo)='blob';", {}, {}), "Images are not stored as binary BLOBs");

    const auto accountApps = f.identity->applications->listAccountApplicationsFullInfo("user-uuid");
    require(std::any_of(accountApps.begin(), accountApps.end(), [&](const auto &app) { return app.appName == "A" && app.appIcon == png; }), "Account list lost icon");
    const auto sessions = f.identity->authController->searchAccountSessions("user-uuid", boost::json::object{});
    const auto &sessionRows = sessions.as_object().at("data").as_array();
    require(std::any_of(sessionRows.begin(), sessionRows.end(), [&](const auto &row) {
        return DataFormat::JSON::ASSTRING(row, "f_appName", "") == "A" && DataFormat::JSON::ASSTRING(row, "icon", "") == png;
    }), "Dashboard session history lost the configured application icon");
    require(std::any_of(sessionRows.begin(), sessionRows.end(), [](const auto &row) {
        return DataFormat::JSON::ASSTRING(row, "f_appName", "") == "B" && row.as_object().at("icon").is_null();
    }), "Session history reused another application's icon");
    const auto directory = f.identity->applications->searchApplications(boost::json::object{{"start", 0}, {"length", 10}});
    const auto &rows = directory.as_object().at("data").as_array();
    require(std::any_of(rows.begin(), rows.end(), [&](const auto &row) {
        return DataFormat::JSON::ASSTRING(row, "appName", "") == "A" && DataFormat::JSON::ASSTRING(row, "icon", "") == png;
    }), "Application directory lost icon");

    // Malformed requests must not partially replace either image.
    for (const boost::json::value bad : {
             boost::json::value(nullptr), boost::json::value("image"),
             boost::json::value(boost::json::object{{"icon", true}}),
             boost::json::value(boost::json::object{{"icon", "https://example.org/icon.png"}}),
             boost::json::value(boost::json::object{{"icon", "data:image/svg+xml;base64,PHN2Zz4="}}),
             boost::json::value(boost::json::object{{"icon", "data:image/jpeg;base64," + png.substr(png.find(',') + 1)}}),
             boost::json::value(boost::json::object{{"icon", png + "garbage"}}),
             boost::json::value(boost::json::object{{"logo", std::string(ApplicationBranding::MAX_LOGO_BYTES * 2, 'A')}}),
             boost::json::value(boost::json::object{{"unknown", nullptr}})})
    {
        require(images.fromJSON(bad).has_value(), "Unsafe image accepted");
    }

    HTTPv1_Base::Request http;
    http.requestLine.setRequestURI("/api/v1/updateApplicationBranding?APP=A");
    require(http.requestLine.urlVars()->fromJSON(boost::json::object{{"APP", "A"}}), "Set AppSync query variables");
    http.headers.add("x-api-key", "A");
    JWT::Token actor;
    actor.setSubject("user-uuid");
    boost::json::value input = boost::json::object{{"appName", "A"}, {"APIKEY", "B"}, {"branding", boost::json::object{{"logo", nullptr}}}};
    RequestContext request;
    request.clientRequest = &http;
    request.inputJSON = &input;
    request.jwtToken = &actor;
    require(AppSync_Endpoints::updateApplicationBranding(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "AppSync accepted another application's key");
    require(f.identity->applications->getApplicationBranding("A")->logo == png, "Unauthorized sync changed image");
    input.as_object()["APIKEY"] = "A";
    require(!AppSync_Endpoints::updateApplicationBranding(nullptr, request, f.client).hasError(), "Authorized sync failed");
    stored = f.identity->applications->getApplicationBranding("A");
    require(stored->icon == png && stored->toJSON().at("logo").is_null(), "Null failed to remove only the logo");
    require(f.sql.qSelectSingleRow("SELECT 1 FROM iam.applications WHERE appName='A' AND appLogo IS NULL;", {}, {}), "Removed logo is not SQL NULL");

    input.as_object()["branding"] = boost::json::object{{"logo", png}};
    auto adminEndpoints = std::make_shared<Endpoints>();
    ApplicationEndpoints::addEndpoints_Applications(adminEndpoints);
    auto adminRequest = request;
    adminRequest.explicitInputJSON = &input;
    APIReturn adminResponse;
    require(adminEndpoints->handleEndpoint(Method::_PATCH, "updateApplicationBranding", adminRequest, {"APP_MODIFY"}, false, {}, &adminResponse)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Anonymous admin image write accepted");
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    require(adminEndpoints->handleEndpoint(Method::_PATCH, "updateApplicationBranding", adminRequest, {}, false, authenticated, &adminResponse)
                == Endpoints::HandleResult::INVALID_SCOPE, "Image write accepted without APP_MODIFY");
    require(adminEndpoints->handleEndpoint(Method::_PATCH, "updateApplicationBranding", adminRequest, {"APP_MODIFY"}, false, authenticated, &adminResponse)
                == Endpoints::HandleResult::SUCCESS && !adminResponse.hasError(), "Manual upload failed");
    auto info = ApplicationEndpoints::getApplicationInfo(nullptr, request, f.client);
    require(DataFormat::JSON::MEMBER_OR_NULL(*info.responseJSON(), "branding").as_object().at("logo").as_string() == png, "Editor cannot retrieve uploaded logo");
    auto publicRequest = request;
    APIReturn publicData;
    require(f.endpoints->handleEndpoint(Method::_GET, "getApplicationLoginPublicData", publicRequest, {}, false, {}, &publicData) == Endpoints::HandleResult::SUCCESS, "Dispatch public branding");
    const auto &publicApp = publicData.responseJSON()->as_object().at("app").as_object();
    require(publicApp.at("branding").as_object().at("logo").as_string() == png, "Login lost logo");
    require(!publicApp.contains("applicationAttributes") && !publicApp.contains("apiKey"), "Branding exposed private settings");

    // Image validation belongs only to the dedicated branding endpoint.
    f.exec("INSERT OR IGNORE INTO iam.applicationScopes(f_appName,scopeId) VALUES('A','KEEP')");
    input.as_object()["branding"] = boost::json::object{{"icon", "invalid"}};
    require(AppSync_Endpoints::updateApplicationBranding(nullptr, request, f.client).hasError(), "Invalid branding accepted");
    require(f.sql.qSelectSingleRow("SELECT 1 FROM iam.applicationScopes WHERE f_appName='A' AND scopeId='KEEP';", {}, {}), "Rejected branding still changed scopes");
    // Access control synchronization ignores image fields, including invalid values and removals.
    input.as_object()["scopes"] = boost::json::array{boost::json::object{{"id", "KEEP"}, {"description", "Keep scope"}}};
    for (const auto &icon : {boost::json::value("invalid"), boost::json::value(nullptr)})
    {
        input.as_object()["branding"] = boost::json::object{{"icon", icon}, {"logo", nullptr}};
        require(!AppSync_Endpoints::updateAccessControlContext(nullptr, request, f.client).hasError(), "Access control sync processed branding");
        stored = f.identity->applications->getApplicationBranding("A");
        require(stored->icon == png && stored->logo == png, "Access control sync changed branding");
        require(f.sql.qSelectSingleRow("SELECT 1 FROM iam.applicationScopes WHERE f_appName='A' AND scopeId='KEEP';", {}, {}), "Access control sync lost supplied scope");
    }
    input.as_object().erase("branding");
    require(!AppSync_Endpoints::updateAccessControlContext(nullptr, request, f.client).hasError(), "Legacy sync failed");
    require(f.identity->applications->getApplicationBranding("A")->logo == png, "Legacy sync cleared manual logo");

    auto attributes = *f.identity->applications->getApplicationAttributes("A");
    attributes.appSyncEnabled = false;
    require(f.identity->applications->updateApplicationAttributes(f.client, "user-uuid", "A", attributes), "Disable sync");
    input.as_object()["branding"] = boost::json::object{{"logo", nullptr}};
    require(AppSync_Endpoints::updateApplicationBranding(nullptr, request, f.client).hasError(), "Disabled sync accepted branding");
    require(!ApplicationEndpoints::updateApplicationBranding(nullptr, request, f.client).hasError(), "Manual removal requires sync");
    require(f.identity->applications->getApplicationBranding("A")->toJSON().at("logo").is_null(), "Manual removal failed");
    attributes.appSyncEnabled = true;
    require(f.identity->applications->updateApplicationAttributes(f.client, "user-uuid", "A", attributes), "Restore sync");
}

/** @brief Keep field-directory flags and extended properties available in a single query. */
static void testAccountFieldDirectory(Fixture &f)
{
    AccountDetailField field;
    field.groupName = "Test fields";
    field.description = "Directory properties";
    field.fieldType = "EMAIL";
    field.isUnique = true;
    field.extendedAttributes = boost::json::object{
        {"visibility", boost::json::object{{"includeInToken", true}, {"includeInAPISync", true}}},
        {"security", boost::json::object{{"canUserEdit", false}, {"canUserView", true}}},
        {"behavior", boost::json::object{{"regexpValidator", "^.+@.+$"}}},
    };
    require(f.identity->accounts->createAccountDetailField(f.client, "user-uuid", "BADGE_FLAGS", field), "Create directory field");
    AccountDetailField minimal;
    minimal.groupName = "Test fields";
    minimal.description = "No extended properties";
    require(f.identity->accounts->createAccountDetailField(f.client, "user-uuid", "BADGE_MINIMAL", minimal), "Create minimal directory field");

    const auto result = f.identity->accounts->searchFields(boost::json::object{});
    const auto &rows = result.as_object().at("data").as_array();
    const auto configured = std::find_if(rows.begin(), rows.end(), [](const boost::json::value &row) {
        return DataFormat::JSON::ASSTRING(row, "fieldName", "") == "BADGE_FLAGS";
    });
    require(configured != rows.end(), "Directory omitted configured field");
    require(configured->as_object().at("extendedAttributes") == field.extendedAttributes, "Directory lost visibility, security or validation properties");
    require(DataFormat::JSON::ASBOOL(*configured, "isUnique", false), "Directory lost Unique");
    require(DataFormat::JSON::ASBOOL(*configured, "isOptionalField", false), "Directory lost Optional");
    require(!DataFormat::JSON::ASBOOL(*configured, "isLoginIdentifier", true), "Directory changed Login Identifier");
    const auto plain = std::find_if(rows.begin(), rows.end(), [](const boost::json::value &row) {
        return DataFormat::JSON::ASSTRING(row, "fieldName", "") == "BADGE_MINIMAL";
    });
    require(plain != rows.end() && plain->as_object().at("extendedAttributes").is_null(), "Directory reused another field's attributes");
}

/** @brief Seed distinct built-in portal icons and preserve custom icons and logos on restart. */
static void testDefaultIAMIcons(Fixture &f)
{
    const std::string custom = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL1sAAAAASUVORK5CYII=";
    require(ApplicationBranding::defaultIcon(IAM_USRPORTAL_APPNAME) != ApplicationBranding::defaultIcon(IAM_ADMPORTAL_APPNAME),
            "Built-in portals share the same icon");
    require(ApplicationBranding::defaultIcon(IAM_LOGINPORTAL_APPNAME) != ApplicationBranding::defaultIcon(IAM_USRPORTAL_APPNAME) &&
                ApplicationBranding::defaultIcon(IAM_LOGINPORTAL_APPNAME) != ApplicationBranding::defaultIcon(IAM_ADMPORTAL_APPNAME),
            "Login portal shares another portal's icon");
    require(!ApplicationBranding::defaultIcon("A"),
            "Default icon assigned to an unrelated application");
    for (const std::string name : {IAM_USRPORTAL_APPNAME, IAM_ADMPORTAL_APPNAME, IAM_LOGINPORTAL_APPNAME})
    {
        const bool previouslyExisted = f.identity->applications->doesApplicationExist(name);
        bool existed = true;
        require(f.identity->initializeApplicationWithScheme(name, "IAM portal", "https://portal.test", 1, &existed) &&
                    existed == previouslyExisted, "Initialize built-in portal with default icon");
        if (!previouslyExisted)
        {
            require(f.identity->applications->getApplicationAttributes(name)->enrollOnRegistration == (name == IAM_USRPORTAL_APPNAME),
                "Built-in portal registration enrollment has the wrong default");
        }
        const auto expected = ApplicationBranding::defaultIcon(name);
        require(expected.has_value(), "Built-in portal has no default icon");
        auto branding = f.identity->applications->getApplicationBranding(name);
        require(branding && branding->icon == expected && branding->toJSON().at("logo").is_null(),
                "New portal lost its default icon");
        ApplicationBranding validated;
        require(!validated.fromJSON(branding->toJSON()), "Built-in icon is not valid application branding");

        // Simulate an existing installation with a logo but no icon.
        ApplicationBranding patch;
        patch.icon = "";
        patch.logo = custom;
        require(f.identity->applications->updateApplicationBranding(f.client, "user-uuid", name, patch), "Prepare missing icon");
        require(f.identity->initializeApplicationWithScheme(name, "IAM portal", "https://portal.test", 1, &existed) && existed,
                "Backfill existing portal icon");
        branding = f.identity->applications->getApplicationBranding(name);
        require(branding && branding->icon == expected && branding->logo == custom, "Icon backfill changed the logo");

        patch.icon = custom;
        patch.logo.reset();
        require(f.identity->applications->updateApplicationBranding(f.client, "user-uuid", name, patch), "Set custom portal icon");
        require(f.identity->initializeApplicationWithScheme(name, "IAM portal", "https://portal.test", 1, &existed),
                "Reinitialize customized portal");
        branding = f.identity->applications->getApplicationBranding(name);
        require(branding && branding->icon == custom && branding->logo == custom, "Restart overwrote custom branding");
    }
}

/** @brief Preserve the browser's JSON login query and remaining session lifetime. */
static void testPortalInitialization(Fixture &f)
{
    auto login = f.call(Method::_GET, "getApplicationLoginPublicData", boost::json::object{{"app", "A"}});
    require(!login.hasError(), "Domain login settings failed");
    const auto &settings = login.responseJSON()->as_object();
    require(settings.at("mode").as_string() == "DOMAIN" && settings.at("app").as_object().at("name").as_string() == "A",
            "Domain login ignored the JSON application ID");

    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    actor.setExpirationTime(time(nullptr) + 120);
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    auto account = WebSessionAuthHandler_Endpoints::getUserPublicData(nullptr, request, f.client);
    const auto age = DataFormat::JSON::ASINT64(*account.responseJSON(), "maxAge", -1);
    require(age > 115 && age <= 120, "Session initialization lost the remaining token lifetime");
    require(account.responseJSON()->as_object().at("logins").as_array().at(0).as_string() == "alice",
            "Session initialization lost password-policy login identifiers");
    actor.setExpirationTime(time(nullptr) - 30);
    account = WebSessionAuthHandler_Endpoints::getUserPublicData(nullptr, request, f.client);
    require(DataFormat::JSON::ASINT64(*account.responseJSON(), "maxAge", -1) == 0, "Expired lifetime became negative");
}

/** @brief Expose monitoring handlers for isolated error and lifecycle checks. */
struct MonitoringEndpoints : AdminPortal_Endpoints_Monitoring
{
    using AdminPortal_Endpoints_Monitoring::getDashboard;
    using AdminPortal_Endpoints_Monitoring::getResourceHistory;
};

/** @brief Verify aggregate counts, token lifetimes, review rules and authorization in isolation. */
static void testAdminDashboard(Fixture &f)
{
    f.exec("SAVEPOINT dashboard_test");
    const auto initial = f.identity->getAdminDashboard();
    require(initial.has_value(), "Initial dashboard query failed");
    require(initial->at("accounts").as_object().at("total").as_uint64() == 1, "Dashboard counted the internal system identity");
    require(initial->at("sessions").as_object().at("active").as_uint64() == 0, "Empty history produced sessions");
    require(initial->at("credentials").as_object().at("expired").as_uint64() == 0, "Non-expiring credentials were counted as expired");
    require(initial->at("daily").as_array().size() == 7, "Dashboard omitted zero-activity days");

    f.exec("UPDATE iam.accounts SET isAdmin=1,expiration='1970-01-01T00:00:00Z' WHERE accountUUID='user-uuid'");
    f.exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) VALUES"
           "('empty','9999-12-31 23:59:59',0,1,0,1),('disabled','2000-01-01 00:00:00',0,0,0,1),"
           "('pending','9999-12-31 23:59:59',0,1,0,0),('blocked','9999-12-31 23:59:59',0,1,1,1)");
    f.exec("INSERT INTO iam.authenticationSlots(slotId,description,function,canSkipWhenExpired,strengthJSONValidator) VALUES"
           "(3,'Plaintext',0,0,'{}'),(4,'Salted',4,1,'{}'),(5,'TOTP',5,0,'{}')");
    f.exec("INSERT INTO iam.authenticationSchemes(schemeId,description) VALUES(2,'Empty'),(3,'Optional'),(4,'TOTP')");
    f.exec("INSERT INTO iam.authenticationSchemeUsedSlots(f_schemeId,f_slotId,orderPriority,optional) VALUES(3,5,0,1),(4,5,0,0)");
    f.exec("INSERT INTO iam.defaultAuthScheme(id,f_defaultSchemeId) VALUES(1,1)");
    f.exec("INSERT INTO iam.accountCredentials(f_AuthSlotId,f_accountUUID,hash,expiration,isLocked,mustChange) VALUES"
           "(3,'user-uuid','expired-secret',datetime('now','-1 day'),0,0),"
           "(4,'user-uuid','renew-secret',datetime('now','+1 day'),1,1)");
    f.exec("INSERT INTO iam.applicationsWebLoginAllowedRedirectURIs(f_appName,loginRedirectURI) VALUES('A','http://example.test/callback')");
    f.exec("INSERT INTO iam.applicationsWebLoginOrigins(f_appName,originUrl) VALUES('A','http://example.test')");
    f.exec("UPDATE iam.applicationsAuthSettings SET accessTokenSigningKey=NULL WHERE f_appName='B'");

    /** @brief Insert a session with independent lifecycle and account/application ownership. */
    const auto session = [&](const std::string &account, const std::string &app, const std::string &accessOffset,
                             const std::string &refreshOffset, const std::string &logout) {
        f.exec("INSERT INTO logs.applicationAccess_accountSessions(f_accountUUID,f_schemeId,f_appName,loginDateTime,"
               "loginIP,loginTLSCN,loginUserAgent,loginExtraData,accessTokenExpiration,refreshTokenExpiration,logoutDateTime) VALUES('" +
               account + "',1,'" + app + "',CURRENT_TIMESTAMP,'','','','',datetime('now','" + accessOffset +
               "'),datetime('now','" + refreshOffset + "')," + logout + ")");
    };
    session("user-uuid", "A", "+1 hour", "+1 day", "NULL");
    session("user-uuid", "A", "+1 hour", "+1 day", "NULL");
    session("user-uuid", "B", "+1 hour", "+1 day", "NULL");
    session("user-uuid", "A", "-1 hour", "+1 day", "NULL");
    session("user-uuid", "A", "+1 hour", "-1 hour", "NULL");
    session("user-uuid", "A", "+1 hour", "+1 day", "CURRENT_TIMESTAMP");
    session("deleted-account", "A", "+1 hour", "+1 day", "NULL");
    session("user-uuid", "deleted-app", "+1 hour", "+1 day", "NULL");
    session("user-uuid", "A", "+1 hour", "+1 day", "CURRENT_TIMESTAMP");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET loginDateTime=datetime('now','-2 days') WHERE id=(SELECT MAX(id) FROM logs.applicationAccess_accountSessions)");
    session("user-uuid", "A", "+1 hour", "+1 day", "CURRENT_TIMESTAMP");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET loginDateTime=datetime('now','-8 days') WHERE id=(SELECT MAX(id) FROM logs.applicationAccess_accountSessions)");
    for (const int status : {0, 100, 113, 106, 112})
    {
        f.exec("INSERT INTO logs.authEvents_accountCredentialValidation(f_accountUUID,f_slotId,logIP,logTLSCN,logUserAgent,logExtraData,logStatus) "
               "VALUES('user-uuid',1,'','','',''," + std::to_string(status) + ")");
    }
    f.exec("INSERT INTO logs.authEvents_accountCredentialValidation(f_accountUUID,f_slotId,logIP,logTLSCN,logUserAgent,logExtraData,logStatus,logDateTime) "
           "VALUES('user-uuid',1,'','','','',106,datetime('now','+1 day'))");
    f.exec("INSERT INTO logs.authEvents_accountCredentialValidation(f_accountUUID,f_slotId,logIP,logTLSCN,logUserAgent,logExtraData,logStatus,logDateTime) "
           "VALUES('user-uuid',1,'','','','',106,strftime('%Y-%m-%dT%H:%M:%SZ','now','start of day','-6 days')),"
           "('user-uuid',1,'','','','',106,datetime('now','start of day','-6 days','-1 second'))");

    const auto data = f.identity->getAdminDashboard();
    require(data.has_value(), "Populated dashboard query failed");
    /** @brief Check a named aggregate with a diagnostic identifying its domain. */
    const auto expectCount = [&](const char *section, const char *name, uint64_t expected) {
        require(data->at(section).as_object().at(name).as_uint64() == expected, std::string("Dashboard count: ") + section + "." + name);
    };
    expectCount("accounts", "total", 5);
    expectCount("accounts", "disabled", 1);
    expectCount("accounts", "blocked", 1);
    expectCount("accounts", "unconfirmed", 1);
    expectCount("accounts", "expired", 1);
    expectCount("sessions", "onlineAccounts", 1);
    expectCount("sessions", "active", 3);
    expectCount("sessions", "idle", 1);
    expectCount("credentials", "expired", 1);
    expectCount("credentials", "expiringSoon", 1);
    expectCount("credentials", "locked", 1);
    expectCount("credentials", "mustChange", 1);
    expectCount("configuration", "plaintextSlots", 1);
    expectCount("configuration", "unsaltedSlots", 2);
    expectCount("configuration", "skippableExpiredSlots", 1);
    expectCount("configuration", "schemesWithoutRequiredSlots", 2);
    expectCount("configuration", "schemesWithoutRequiredTotp", 3);
    expectCount("configuration", "missingDefaultScheme", 0);
    expectCount("configuration", "applicationsMissingKeys", 1);
    expectCount("configuration", "applicationsWithHttpUrls", 1);
    expectCount("configuration", "accountsWithoutCredentials", 1);
    expectCount("configuration", "administratorsWithoutTotp", 1);
    expectCount("activity", "signInsLast24Hours", 8);
    expectCount("activity", "failedChecksLast24Hours", 2);
    const auto &today = data->at("daily").as_array().back().as_object();
    require(today.at("signIns").as_uint64() == 8 && today.at("failedChecks").as_uint64() == 2, "Daily buckets lost activity or counted valid renewal checks as failures");
    require(data->at("daily").as_array().at(4).as_object().at("signIns").as_uint64() == 1, "Chart omitted historical sign-ins");
    require(data->at("daily").as_array().front().as_object().at("failedChecks").as_uint64() == 1, "Chart mishandled the UTC week boundary");
    require(boost::json::serialize(*data).find("expired-secret") == std::string::npos, "Dashboard exposed a credential");

    f.exec("INSERT INTO iam.accountCredentials(f_AuthSlotId,f_accountUUID,hash) VALUES(5,'user-uuid','totp-secret')");
    require(f.identity->getAdminDashboard()->at("configuration").as_object().at("administratorsWithoutTotp").as_uint64() == 0,
            "Usable TOTP enrollment did not resolve the administrator check");
    f.exec("UPDATE iam.accountCredentials SET expiration='1970-01-01T00:00:00Z' WHERE f_AuthSlotId=5");
    require(f.identity->getAdminDashboard()->at("configuration").as_object().at("administratorsWithoutTotp").as_uint64() == 0,
            "Non-expiring TOTP was considered unusable");
    f.exec("UPDATE iam.accountCredentials SET isLocked=1 WHERE f_AuthSlotId=5");
    require(f.identity->getAdminDashboard()->at("configuration").as_object().at("administratorsWithoutTotp").as_uint64() == 1,
            "Locked TOTP was considered usable");

    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    RequestContext request;
    request.clientRequest = &http;
    boost::json::value input = boost::json::object{};
    request.explicitInputJSON = &input;
    APIReturn response;
    const std::set<std::string> scopes{"ACCOUNT_READ", "AUTH_READ", "APP_READ", "CONFIG_READ"};
    require(endpoints->handleEndpoint(Method::_GET, "getDashboard", request, scopes, false, {}, &response)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Dashboard allowed anonymous access");
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    for (const auto &scope : scopes)
    {
        auto incomplete = scopes;
        incomplete.erase(scope);
        require(endpoints->handleEndpoint(Method::_GET, "getDashboard", request, incomplete, false, authenticated, &response)
                    == Endpoints::HandleResult::INVALID_SCOPE, "Dashboard omitted required read scope: " + scope);
    }
    require(endpoints->handleEndpoint(Method::_GET, "getDashboard", request, scopes, false, authenticated, &response)
                == Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized dashboard read failed");
    // A storage failure must be surfaced, never replaced by a healthy empty response.
    f.exec("ALTER TABLE iam.accountCredentials RENAME TO dashboard_hidden_credentials");
    require(!f.identity->getAdminDashboard(), "Dashboard hid a query failure");
    require(MonitoringEndpoints::getDashboard(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_500_INTERNAL_SERVER_ERROR,
            "Dashboard endpoint hid a query failure");
    f.exec("ROLLBACK TO dashboard_test");
    f.exec("RELEASE dashboard_test");
}

/** @brief Restrict process telemetry to configuration readers and validate history requests. */
static void testResourceHistory(Fixture &f)
{
    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    RequestContext request;
    request.clientRequest = &http;
    boost::json::value input = boost::json::object{{"resolution", "3s"}};
    request.explicitInputJSON = &input;
    request.inputJSON = &input;
    APIReturn response;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    require(endpoints->handleEndpoint(Method::_GET, "getResourceHistory", request, {"CONFIG_READ"}, false, {}, &response)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Resource history allowed anonymous access");
    require(endpoints->handleEndpoint(Method::_GET, "getResourceHistory", request, {"ACCOUNT_READ", "AUTH_READ", "APP_READ"}, false, authenticated, &response)
                == Endpoints::HandleResult::INVALID_SCOPE, "Resource history allowed access without CONFIG_READ");
    require(MonitoringEndpoints::getResourceHistory(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_503_SERVICE_UNAVAILABLE,
            "An uninitialized resource sensor was presented as available");

    Globals::resourceSensing.start(2, {{"3s", std::chrono::seconds(3)}, {"1m", std::chrono::seconds(60)},
                                     {"60m", std::chrono::seconds(3600)}}, "uFastAuthD3");
    // Wait only for the immediate OS sample; this does not depend on CPU load or rate values.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (Globals::resourceSensing.history("60m").at("latest").is_null() && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    for (const auto resolution : {"3s", "1m", "60m"})
    {
        input = boost::json::object{{"resolution", resolution}};
        require(endpoints->handleEndpoint(Method::_GET, "getResourceHistory", request, {"CONFIG_READ"}, false, authenticated, &response)
                    == Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized resource history failed");
        const auto &history = response.responseJSON()->as_object();
        require(history.at("resolution").as_string() == resolution && history.at("capacity").as_uint64() == 2,
                "Resource endpoint returned incorrect history metadata");
        require(history.at("running").as_bool() && history.at("samples").as_array().size() == 1,
                "Resource endpoint did not return the immediate sample");
        require(history.at("latest").as_object().at("processId").is_number(), "Resource endpoint omitted native process measurements");
        require(history.at("latest").as_object().at("processCpuPercent").is_null(), "First resource sample fabricated a CPU rate");
    }
    const auto originalConfig = Globals::pConfig;
    Globals::pConfig.put("ResourceMonitor.Enabled", false);
    require(MonitoringEndpoints::getResourceHistory(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_503_SERVICE_UNAVAILABLE,
            "Disabled resource monitoring was exposed as available");
    Globals::pConfig = originalConfig;
    for (const auto &invalid : {boost::json::value(nullptr), boost::json::value(3), boost::json::value("5s"), boost::json::value("")})
    {
        input = boost::json::object{{"resolution", invalid}};
        require(MonitoringEndpoints::getResourceHistory(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
                "Resource endpoint accepted an unsupported resolution");
    }
    input = boost::json::object{};
    require(MonitoringEndpoints::getResourceHistory(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
            "Resource endpoint accepted a missing resolution");
    Globals::resourceSensing.stop();
    input = boost::json::object{{"resolution", "3s"}};
    response = MonitoringEndpoints::getResourceHistory(nullptr, request, f.client);
    require(!response.hasError() && !response.responseJSON()->as_object().at("running").as_bool(), "Stopped resource sensor was shown as running");
}

/** @brief Verify global log filtering, retained history, page bounds and authorization. */
static void testAdminLogs(Fixture &f)
{
    f.exec("SAVEPOINT admin_logs_test");
    f.exec("DELETE FROM logs.applicationAccess_accountSessions");
    f.exec("DELETE FROM logs.authEvents_accountCredentialValidation");
    auto client = f.client;
    client.ipAddress = "2001:db8::10";
    client.userAgent = "log_%\\literal<script>";
    const time_t now = time(nullptr);
    for (const auto id : {"active", "idle", "expired", "closed", "deleted-account", "deleted-app"})
    {
        f.identity->authController->insertApplicationAccountAccessAuthLog(
            std::string_view(id) == "deleted-account" ? "deleted" : "user-uuid",
            std::string_view(id) == "deleted-app" ? "deleted" : "A", 1, client, id, "private-access-id", now + 3600, now + 7200);
    }
    f.exec("UPDATE logs.applicationAccess_accountSessions SET accessTokenExpiration='2000-01-01 00:00:00' WHERE refresherTokenId='idle'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET refreshTokenExpiration='2000-01-01 00:00:00' WHERE refresherTokenId='expired'");
    f.exec("UPDATE logs.applicationAccess_accountSessions SET logoutDateTime=CURRENT_TIMESTAMP,logoutReason=4 WHERE refresherTokenId='closed'");
    const auto current = f.identity->searchAdminLogs("current", boost::json::object{});
    require(current && DataFormat::JSON::ASUINT64(*current, "recordsTotal", 0) == 2 &&
                DataFormat::JSON::ASUINT64(*current, "accountsCount", 0) == 1, "Current log view counted expired or deleted entities");
    const auto history = f.identity->searchAdminLogs("history", boost::json::object{{"length", 1}, {"start", 1}});
    require(history && DataFormat::JSON::ASUINT64(*history, "recordsTotal", 0) == 6 && history->at("data").as_array().size() == 1,
            "Login history lost deleted entities or ignored pagination");
    require(boost::json::serialize(*history).find("private-access-id") == std::string::npos &&
                boost::json::serialize(*history).find("refresherTokenId") == std::string::npos, "Log search exposed token identifiers");
    const auto idle = f.identity->searchAdminLogs("history", boost::json::object{{"status", "idle"}, {"ip", client.ipAddress}});
    require(idle && DataFormat::JSON::ASUINT64(*idle, "recordsFiltered", 0) == 1 &&
                idle->at("data").as_array().front().as_object().at("endedAt").as_string().empty(), "Idle filter or nullable session details failed");
    for (const auto search : {"%", "_", "\\literal", "<script>"})
    {
        const auto found = f.identity->searchAdminLogs("history", boost::json::object{{"search", search}});
        require(found && DataFormat::JSON::ASUINT64(*found, "recordsFiltered", 0) == 6, "Literal search failed");
    }
    for (const auto filters : {boost::json::object{{"search", "' OR 1=1 --"}}, boost::json::object{{"search", "%%"}},
                               boost::json::object{{"accountUUID", "deleted"}, {"appName", "missing"}},
                               boost::json::object{{"to", 1}}})
    {
        const auto none = f.identity->searchAdminLogs("history", filters);
        require(none && DataFormat::JSON::ASUINT64(*none, "recordsFiltered", 99) == 0, "Search broadened a literal or date filter");
    }
    for (const auto code : {0, 100, 113, 106})
    {
        f.identity->authController->insertAccountAuthCredentialSlotLog("user-uuid", 1, client, code);
    }
    for (const auto state : {"success", "expired_credential", "change_required", "failed"})
    {
        const auto checks = f.identity->searchAdminLogs("authentication", boost::json::object{{"status", state}});
        require(checks && DataFormat::JSON::ASUINT64(*checks, "recordsFiltered", 0) == 1, "Credential checks misclassified a warning or failure");
    }

    // Exercise every audit source with one unique marker, including actor and target metadata.
    const auto action = SecurityEventAction::UPDATE;
    const std::string marker = "audit-log-regression";
    f.identity->logSecurityEventOnAccounts("user-uuid", action, marker, "actor", client);
    f.identity->logSecurityEventOnAccountCredentials("user-uuid", 1, action, marker, "actor", client);
    f.identity->logSecurityEventOnAuthenticationSlots(1, action, marker, "actor", client);
    f.identity->logSecurityEventOnAuthenticationSchemes(1, action, marker, "actor", client);
    f.identity->logSecurityEventOnAccountDetailFields("USERNAME", action, marker, "actor", client);
    f.identity->logSecurityEventOnApplications("A", action, marker, "actor", client);
    f.identity->logSecurityEventOnApplicationRoles("A", "role", "user-uuid", action, marker, "actor", client);
    f.identity->logSecurityEventApplicationScopes("A", "scope", "user-uuid", action, marker, "actor", client);
    f.identity->logSecurityEventOnApplicationActivities("A", "LOGIN", 1, action, marker, "actor", client);
    const auto audit = f.identity->searchAdminLogs("audit", boost::json::object{{"search", marker}, {"status", "UPDATE"}});
    require(audit && DataFormat::JSON::ASUINT64(*audit, "recordsFiltered", 0) == 9, "Audit omitted an event category");
    const auto category = f.identity->searchAdminLogs("audit", boost::json::object{{"search", marker}, {"category", "roles"}, {"appName", "A"}});
    require(category && category->at("data").as_array().size() == 1 &&
                category->at("data").as_array().front().as_object().at("actor") == "actor", "Audit category or actor metadata failed");

    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    RequestContext request;
    request.clientRequest = &http;
    boost::json::value input = boost::json::object{};
    request.explicitInputJSON = &input;
    APIReturn response;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    for (const std::string endpoint : {"searchLoggedInUsers", "searchLoginHistory", "searchAuthenticationEvents", "searchSecurityAudit"})
    {
        std::set<std::string> scopes{"ACCOUNT_READ", "AUTH_READ"};
        if (endpoint != "searchAuthenticationEvents")
        {
            scopes.insert("APP_READ");
        }
        if (endpoint == "searchSecurityAudit")
        {
            scopes.insert("CONFIG_READ");
        }
        input = boost::json::object{};
        require(endpoints->handleEndpoint(Method::_GET, endpoint, request, scopes, false, {}, &response) ==
                    Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Log endpoint allowed anonymous access");
        for (const auto &scope : scopes)
        {
            auto incomplete = scopes;
            incomplete.erase(scope);
            require(endpoints->handleEndpoint(Method::_GET, endpoint, request, incomplete, false, authenticated, &response) ==
                        Endpoints::HandleResult::INVALID_SCOPE, "Log endpoint omitted a required read scope");
        }
        require(endpoints->handleEndpoint(Method::_GET, endpoint, request, scopes, false, authenticated, &response) ==
                    Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized log read failed");
        for (const boost::json::value invalid : {boost::json::value(nullptr), boost::json::value(boost::json::object{{"length", 101}}),
             boost::json::value(boost::json::object{{"length", -1}}), boost::json::value(boost::json::object{{"start", 1.5}}),
             boost::json::value(boost::json::object{{"sort", "occurredAt;DELETE"}}), boost::json::value(boost::json::object{{"direction", "sideways"}}),
             boost::json::value(boost::json::object{{"search", 42}}), boost::json::value(boost::json::object{{"status", "bogus"}}),
             boost::json::value(boost::json::object{{"from", 2}, {"to", 1}}), boost::json::value(boost::json::object{{"category", "bogus"}})})
        {
            input = invalid;
            require(endpoints->handleEndpoint(Method::_GET, endpoint, request, scopes, false, authenticated, &response) ==
                        Endpoints::HandleResult::SUCCESS && response.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
                    "Log endpoint accepted malformed filters");
        }
    }
    f.exec("ALTER TABLE logs.applicationAccess_accountSessions RENAME TO hidden_log_sessions");
    require(!f.identity->searchAdminLogs("history", boost::json::object{}), "Log search hid a storage failure");
    f.exec("ROLLBACK TO admin_logs_test");
    f.exec("RELEASE admin_logs_test");
}

/** @brief Exercise photo policy, bounded container readers, persistence, identity isolation and authenticated reads. */
static void testAccountImages(Fixture &f)
{
    const auto previousDisplayName = f.identity->accounts->getAccountDisplayName("user-uuid");
    auto field = f.identity->accounts->getAccountDetailField("PROFILE_IMAGE");
    require(field && field->fieldType == "IMAGE" && field->canUserEdit(), "Default photo field missing");
    const std::string png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGNkYPjPwMDAxMDAwMDAAAALHwEDmIWXfgAAAABJRU5ErkJggg==";
    const std::string jpeg = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAACAAIDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDxyiiiv3E8w//Z";
    const std::string gif = "data:image/gif;base64,R0lGODdhAgACAIEAAAAA/wAAAAAAAAAAACwAAAAAAgACAAAIBgABCAQQEAA7";
    for (const auto &value : {png, jpeg, gif})
    {
        require(AccountImage::validate(value, field->extendedAttributes), "Raster container validation failed: " + value.substr(0, value.find(';')));
    }
    for (const auto &bad : {std::string("https://example.test/photo.png"), std::string("data:image/svg+xml;base64,PHN2Zz4="),
            std::string("data:image/png;base64,aGVsbG8="), png + "garbage", png + "\n",
            std::string("data:image/jpeg;base64,") + png.substr(png.find(',') + 1),
            std::string("data:image/png;base64,") + std::string(3 * 1024 * 1024, 'A'), gif.substr(0, gif.size() - 4)})
    {
        require(!AccountImage::validate(bad, field->extendedAttributes), "Unsafe image accepted: " + bad.substr(0, 50));
    }
    // Every proper prefix of these complete containers must fail without reading past the input.
    for (const auto &image : {png, jpeg, gif})
    {
        const auto separator = image.find(',') + 1;
        const auto bytes = Core::Helpers::Encoders::decodeFromBase64(image.substr(separator));
        for (size_t size = 0; size < bytes.size(); ++size)
        {
            const auto truncated = image.substr(0, separator) + Core::Helpers::Encoders::encodeToBase64(std::string_view(bytes).substr(0, size));
            require(!AccountImage::validate(truncated, field->extendedAttributes), "Truncated container accepted");
        }
    }
    auto mutate = [](const std::string &image, size_t offset, unsigned char value) {
        const auto separator = image.find(',') + 1;
        auto bytes = Core::Helpers::Encoders::decodeFromBase64(image.substr(separator));
        bytes.at(offset) = static_cast<char>(value);
        return image.substr(0, separator) + Core::Helpers::Encoders::encodeToBase64(bytes);
    };
    require(!AccountImage::validate(mutate(png, 8, 0xff), field->extendedAttributes), "PNG chunk length overflow accepted");
    require(!AccountImage::validate(mutate(png, 29, 0), field->extendedAttributes), "PNG CRC mismatch accepted");
    require(!AccountImage::validate(mutate(jpeg, 4, 0xff), field->extendedAttributes), "JPEG segment length overflow accepted");
    require(!AccountImage::validate(mutate(gif, 7, 0xff), field->extendedAttributes), "GIF dimensions outside policy accepted");
    require(!AccountImage::validate(mutate(gif, 36, 0xff), field->extendedAttributes), "GIF sub-block overflow accepted");
    require(!AccountImage::validate(png, boost::json::object{}), "Missing image limits silently used hardcoded defaults");
    auto incomplete = *field;
    incomplete.extendedAttributes.as_object().at("image").as_object().erase("maxBytes");
    require(!AccountImage::validDefinition(incomplete), "Image definition accepted missing upload limits");
    auto policy = field->extendedAttributes;
    policy.as_object().at("image").as_object()["maxWidth"] = 1;
    require(!AccountImage::validate(png, policy), "Dimension policy ignored");
    policy = field->extendedAttributes;
    policy.as_object().at("image").as_object()["maxBytes"] = 10;
    require(!AccountImage::validate(png, policy), "Upload byte policy ignored");
    policy = field->extendedAttributes;
    policy.as_object().at("image").as_object()["mimeTypes"] = boost::json::array{"image/jpeg"};
    require(!AccountImage::validate(png, policy), "Allowed MIME policy ignored");
    field->isLoginIdentifier = true;
    field->isUnique = true;
    require(!f.identity->accounts->createAccountDetailField(f.client, "user-uuid", "UNSAFE_IMAGE", *field), "Image allowed as login identifier");
    field->isLoginIdentifier = false;
    field->isUnique = false;
    field->extendedAttributes.as_object().at("visibility").as_object()["includeInToken"] = true;
    require(f.identity->accounts->updateAccountDetailField(f.client, "user-uuid", "PROFILE_IMAGE", *field) ==
        IdentityManager::Accounts::UpdateAccountDetailFieldResult::SUCCESS, "Update image definition");
    auto update = [&](const std::string &value) {
        return f.identity->accounts->updateAccountDetailFieldValues(f.client, "user-uuid", "user-uuid", {{"PROFILE_IMAGE", value}}, false);
    };
    for (const auto &original : {jpeg, gif, png})
    {
        require(update(original).status == UpdateAccountDetailFieldValuesResult::Status::SUCCESS, "Authenticated photo update failed");
        require(f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value == original,
            "Original image bytes or MIME type changed before storage");
    }
    const auto stored = f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value;
    require(stored && *stored == png, "Stored image differs from the original upload");
    require(update(*stored).status == UpdateAccountDetailFieldValuesResult::Status::SUCCESS, "Unchanged image could not be saved");
    // Tightening a saved policy must reject even an unchanged image, without replacing the stored value.
    field->extendedAttributes.as_object().at("image").as_object()["maxWidth"] = 1;
    require(f.identity->accounts->updateAccountDetailField(f.client, "user-uuid", "PROFILE_IMAGE", *field) ==
        IdentityManager::Accounts::UpdateAccountDetailFieldResult::SUCCESS, "Tighten image policy");
    require(update(*stored).status == UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED &&
        f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value == stored,
        "Noncompliant image was accepted under the updated policy");
    field->extendedAttributes.as_object().at("image").as_object()["maxWidth"] = 4096;
    require(f.identity->accounts->updateAccountDetailField(f.client, "user-uuid", "PROFILE_IMAGE", *field) ==
        IdentityManager::Accounts::UpdateAccountDetailFieldResult::SUCCESS, "Restore image policy");
    require(f.identity->accounts->updateAccountDetailFieldValues(f.client, "user-uuid", "user-uuid", {}, false).status ==
        UpdateAccountDetailFieldValuesResult::Status::SUCCESS &&
        f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value == stored,
        "Omitted image was erased while saving other fields");
    require(update("javascript:bad").status == UpdateAccountDetailFieldValuesResult::Status::IMAGE_VALIDATION_FAILED, "Invalid upload did not fail");
    require(f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value == stored, "Invalid upload destroyed previous image");
    require(f.identity->accounts->getAccountDetailFieldValues("user-uuid", AccountDetailsToShow::TOKEN).count("PROFILE_IMAGE") == 0, "Photo leaked into token claims");
    require(!f.identity->accounts->getAccountUUIDByAccountName(*stored), "Photo became a login identifier");
    require(f.identity->accounts->getAccountDisplayName("user-uuid") == previousDisplayName, "Photo changed login display name");
    for (const bool admin : {false, true})
    {
        auto endpoints = std::make_shared<Endpoints>();
        if (admin)
        {
            AdminPortal_Endpoints::addEndpoints(endpoints);
        }
        else
        {
            UserPortal_Endpoints::addEndpoints(endpoints);
        }
        HTTPv1_Base::Request http;
        JWT::Token actor;
        actor.setSubject("user-uuid");
        RequestContext request;
        request.clientRequest = &http;
        request.jwtToken = &actor;
        boost::json::value input = boost::json::object{{"accountUUID", "other-user"}};
        request.explicitInputJSON = &input;
        APIReturn response;
        require(endpoints->handleEndpoint(Method::_GET, "getProfileImage", request, {}, false, {}, &response) ==
            Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Photo endpoint allowed anonymous access");
        Server::WebRESTFul::Security::ReceivedAuth authenticated;
        authenticated.hasVerifiedJWTAccessTokenCookie = true;
        require(endpoints->handleEndpoint(Method::_GET, "getProfileImage", request, {}, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS && DataFormat::JSON::ASSTRING(*response.responseJSON(), "image", "") == *stored,
            "Photo endpoint did not use authenticated subject");
        require(response.httpExtraHeaders.at("Cache-Control") == "no-store", "Private photo response was cacheable");
        actor.setSubject("other-user");
        require(endpoints->handleEndpoint(Method::_GET, "getProfileImage", request, {}, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS && response.responseJSON()->as_object().at("image").is_null(), "Photo crossed account boundary");
    }
    require(update("").status == UpdateAccountDetailFieldValuesResult::Status::SUCCESS &&
        f.identity->accounts->getAccountDetailFieldValues("user-uuid").at("PROFILE_IMAGE").value.value_or("").empty(), "Photo removal failed");
}

/** @brief Verify real group foreign keys, independent ordering, cascade rollback, and editor output. */
static void testAccountFieldGroups(Fixture &f)
{
    auto *accounts = f.identity->accounts;
    require(accounts->createAccountDetailFieldGroup(f.client, "user-uuid", "Personal details"), "Create personal group");
    require(accounts->createAccountDetailFieldGroup(f.client, "user-uuid", "Contact Details"), "Create contact group");
    require(!accounts->createAccountDetailFieldGroup(f.client, "user-uuid", "Personal details"), "Duplicate group accepted");
    for (const std::string &name : std::vector<std::string>{"", " ", " Leading space", "Line\nbreak", std::string(257, 'x')})
    {
        require(!accounts->createAccountDetailFieldGroup(f.client, "user-uuid", name), "Invalid group name accepted");
    }
    const auto relevantGroups = [&]() {
        auto all = accounts->listAccountDetailFieldGroups();
        require(all.has_value(), "Read field groups");
        std::vector<AccountDetailFieldGroup> relevant;
        std::copy_if(all->begin(), all->end(), std::back_inserter(relevant), [](const AccountDetailFieldGroup &group) {
            return group.groupName == "Personal details" || group.groupName == "Contact Details";
        });
        return relevant;
    };
    const auto groups = relevantGroups();
    require(groups.size() == 2 && groups.at(0).groupName == "Personal details" &&
        groups.at(0).orderPriority < groups.at(1).orderPriority, "Groups did not retain their creation order");

    AccountDetailField field;
    field.groupName = "Test fields";
    field.description = "Grouped account detail";
    field.groupName = "Personal details";
    field.extendedAttributes = boost::json::object{
        {"security", boost::json::object{{"canUserEdit", true}, {"canUserView", true}}}, {"custom", "preserve this"}
    };
    for (const std::string name : {"GROUPED_FIRSTNAME", "GROUPED_LASTNAME"})
    {
        require(accounts->createAccountDetailField(f.client, "user-uuid", name, field), "Create personal field");
    }
    field.groupName = "Contact Details";
    require(accounts->createAccountDetailField(f.client, "user-uuid", "GROUPED_EMAIL", field), "Create contact field");
    f.exec("INSERT INTO iam.accountDetailValues(f_accountUUID,f_fieldName,value) VALUES('user-uuid','GROUPED_FIRSTNAME','Alex'),('user-uuid','GROUPED_LASTNAME','Morgan')");
    require(!f.sql.qExecuteEx("UPDATE iam.accountDetailFields SET f_groupName='Missing group' WHERE fieldName='GROUPED_FIRSTNAME'"), "Database accepted an invalid foreign key");
    auto invalid = field;
    invalid.groupName = "Missing group";
    require(!accounts->createAccountDetailField(f.client, "user-uuid", "INVALID_GROUP_DETAIL", invalid), "Unknown group accepted on create");
    require(accounts->updateAccountDetailField(f.client, "user-uuid", "GROUPED_FIRSTNAME", invalid) ==
        IdentityManager::Accounts::UpdateAccountDetailFieldResult::INVALID_GROUP, "Unknown group accepted on update");
    const auto first = accounts->getAccountDetailField("GROUPED_FIRSTNAME");
    const auto last = accounts->getAccountDetailField("GROUPED_LASTNAME");
    require(first && last && first->groupName == last->groupName && first->groupName == "Personal details", "Names were not associated with the same group");
    require(!first->extendedAttributes.as_object().contains("groupName"), "Group assignment leaked back into JSON metadata");

    require(accounts->moveAccountDetailFieldGroup(f.client, "user-uuid", "Contact Details", true), "Move contact group up");
    const auto moved = relevantGroups();
    require(moved.at(0).groupName == "Contact Details" && moved.at(1).groupName == "Personal details", "Move did not persist group order");
    require(accounts->getAccountDetailField("GROUPED_FIRSTNAME")->orderPriority == first->orderPriority &&
        accounts->getAccountDetailField("GROUPED_LASTNAME")->orderPriority == last->orderPriority, "Group move changed field order");
    auto values = accounts->getAccountDetailFieldValues("user-uuid");
    require(values.at("GROUPED_EMAIL").groupOrderPriority < values.at("GROUPED_FIRSTNAME").groupOrderPriority, "Editor omitted group order");
    // Both editors must sort by group priority before each field's priority.
    for (const bool admin : {false, true})
    {
        auto editorEndpoints = std::make_shared<Endpoints>();
        if (admin)
        {
            AdminPortal_Endpoints::addEndpoints(editorEndpoints);
        }
        else
        {
            UserPortal_Endpoints::addEndpoints(editorEndpoints);
        }
        HTTPv1_Base::Request http;
        JWT::Token actor;
        actor.setSubject("user-uuid");
        RequestContext request;
        request.clientRequest = &http;
        request.jwtToken = &actor;
        boost::json::value input = boost::json::object{{"accountUUID", "user-uuid"}};
        request.explicitInputJSON = &input;
        Server::WebRESTFul::Security::ReceivedAuth authenticated;
        authenticated.hasVerifiedJWTAccessTokenCookie = true;
        APIReturn response;
        require(editorEndpoints->handleEndpoint(Method::_GET, "getAccountDetailFieldsValues", request, {"ACCOUNT_READ"}, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS && !response.hasError(), "Grouped editor read failed");
        std::vector<boost::json::value> rows;
        for (const auto &row : response.responseJSON()->as_array())
        {
            if (DataFormat::JSON::ASSTRING(row, "name", "").find("GROUPED_") == 0)
            {
                rows.push_back(row);
            }
        }
        require(rows.size() >= 3 && DataFormat::JSON::ASSTRING(rows[0], "name", "") == "GROUPED_EMAIL" &&
            DataFormat::JSON::ASSTRING(rows[1], "name", "") == "GROUPED_FIRSTNAME" &&
            DataFormat::JSON::ASSTRING(rows[2], "name", "") == "GROUPED_LASTNAME", "Editor ignored group priority or reordered names");
    }
    require(accounts->moveAccountDetailFieldGroup(f.client, "user-uuid", "Contact Details", false), "Move contact group down");

    require(!accounts->moveAccountDetailFieldGroup(f.client, "user-uuid", "Missing group", true), "Missing group moved");
    f.exec("CREATE TRIGGER iam.rejectGroupMove BEFORE UPDATE OF orderPriority ON accountDetailFieldGroups "
           "WHEN OLD.groupName='Contact Details' BEGIN SELECT RAISE(ABORT,'test order failure'); END");
    require(!accounts->moveAccountDetailFieldGroup(f.client, "user-uuid", "Personal details", false), "Failed group order update committed");
    require(relevantGroups().at(0).groupName == "Personal details", "Failed move partially reordered groups");
    f.exec("DROP TRIGGER iam.rejectGroupMove");

    require(!accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal details", "Contact Details"), "Rename overwrote another group");
    f.exec("CREATE TRIGGER iam.rejectGroupAssignment BEFORE UPDATE OF f_groupName ON accountDetailFields "
           "WHEN OLD.fieldName='GROUPED_LASTNAME' BEGIN SELECT RAISE(ABORT,'test cascade failure'); END");
    require(!accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal details", "Rollback group"), "Failed cascade committed a rename");
    require(!accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal details", ""), "Failed cascade committed a deletion");
    require(accounts->getAccountDetailField("GROUPED_FIRSTNAME")->groupName == "Personal details", "Cascade rollback changed the first field");
    f.exec("DROP TRIGGER iam.rejectGroupAssignment");
    require(accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal details", "Personal & Profile"), "Rename group");
    require(accounts->getAccountDetailField("GROUPED_FIRSTNAME")->groupName == "Personal & Profile" &&
        accounts->getAccountDetailField("GROUPED_LASTNAME")->groupName == "Personal & Profile", "Foreign key did not cascade the rename");
    require(!accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal & Profile", ""), "Deleted a populated group");
    auto reassigned = *accounts->getAccountDetailField("GROUPED_FIRSTNAME");
    reassigned.groupName.clear();
    require(accounts->updateAccountDetailField(f.client, "user-uuid", "GROUPED_FIRSTNAME", reassigned) ==
        IdentityManager::Accounts::UpdateAccountDetailFieldResult::INVALID_GROUP, "Accepted an empty group");
    require(!accounts->createAccountDetailField(f.client, "user-uuid", "NO_GROUP", reassigned), "Created an ungrouped field");
    require(!f.sql.qExecuteEx("UPDATE iam.accountDetailFields SET f_groupName=NULL WHERE fieldName='GROUPED_FIRSTNAME'"), "Database accepted a null group");
    require(!f.sql.qExecuteEx("UPDATE iam.accountDetailFields SET f_groupName='' WHERE fieldName='GROUPED_FIRSTNAME'"), "Database accepted an empty group");
    const auto otherPriority = accounts->getAccountDetailField("GROUPED_EMAIL")->orderPriority;
    require(accounts->moveAccountDetailFieldDown(f.client, "user-uuid", "GROUPED_FIRSTNAME"), "Move first name down within its group");
    require(accounts->getAccountDetailField("GROUPED_FIRSTNAME")->orderPriority > accounts->getAccountDetailField("GROUPED_LASTNAME")->orderPriority, "Field did not move within its group");
    require(accounts->getAccountDetailField("GROUPED_EMAIL")->orderPriority == otherPriority, "Field move changed another group");
    require(accounts->moveAccountDetailFieldDown(f.client, "user-uuid", "GROUPED_FIRSTNAME"), "Last field boundary move failed");
    for (const std::string name : {"GROUPED_FIRSTNAME", "GROUPED_LASTNAME"})
    {
        reassigned = *accounts->getAccountDetailField(name);
        reassigned.groupName = "Contact Details";
        require(accounts->updateAccountDetailField(f.client, "user-uuid", name, reassigned) ==
            IdentityManager::Accounts::UpdateAccountDetailFieldResult::SUCCESS, "Reassign field to another group");
    }
    require(accounts->changeAccountDetailFieldGroup(f.client, "user-uuid", "Personal & Profile", ""), "Delete empty group");
    require(accounts->getAccountDetailField("GROUPED_FIRSTNAME")->groupName == "Contact Details" &&
        accounts->getAccountDetailField("GROUPED_FIRSTNAME")->extendedAttributes == field.extendedAttributes, "Reassignment changed field metadata");
    values = accounts->getAccountDetailFieldValues("user-uuid");
    require(values.at("GROUPED_FIRSTNAME").value == "Alex" && values.at("GROUPED_LASTNAME").value == "Morgan", "Group deletion erased names");

    // Group configuration endpoints require a verified cookie and configuration scopes.
    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    boost::json::value input = boost::json::object{{"groupName", "API group"}, {"newName", "Renamed API group"}, {"direction", "up"}};
    request.explicitInputJSON = &input;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    for (const auto &[method, endpoint] : std::vector<std::pair<Method, std::string>>{
        {Method::_GET, "listAccountDetailFieldGroups"}, {Method::_POST, "createAccountDetailFieldGroup"},
        {Method::_PATCH, "moveAccountDetailFieldGroup"}, {Method::_PUT, "renameAccountDetailFieldGroup"},
        {Method::_DELETE, "removeAccountDetailFieldGroup"}})
    {
        const std::set<std::string> scopes{method == Method::_GET ? "CONFIG_READ" : "CONFIG_WRITE"};
        APIReturn response;
        require(endpoints->handleEndpoint(method, endpoint, request, scopes, false, {}, &response) ==
            Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Anonymous field group access accepted");
        require(endpoints->handleEndpoint(method, endpoint, request, {}, false, authenticated, &response) ==
            Endpoints::HandleResult::INVALID_SCOPE, "Field group access without configuration scope accepted");
        require(endpoints->handleEndpoint(method, endpoint, request, scopes, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized field group operation failed: " + endpoint);
        if (method == Method::_PUT)
        {
            input.as_object()["groupName"] = "Renamed API group";
        }
    }
    f.exec("ALTER TABLE iam.accountDetailFieldGroups RENAME TO hiddenFieldGroups");
    require(!accounts->listAccountDetailFieldGroups(), "Group list hid a database failure");
    f.exec("ALTER TABLE iam.hiddenFieldGroups RENAME TO accountDetailFieldGroups");
}

/** @brief Preserve account history while deleting identifying details and denying further access. */
static void testAccountDeletion(Fixture &f)
{
    auto *accounts = f.identity->accounts;
    f.exec("UPDATE iam.accounts SET isAdmin=1 WHERE accountUUID='user-uuid'");
    require(accounts->createAccountDetailFieldGroup(f.client, "user-uuid", "Removal test fields"), "Create removal field group");
    f.exec("INSERT INTO iam.accountDetailFields(fieldName,fieldDescription,isUnique,orderPriority,f_groupName) "
           "VALUES('REMOVAL_UNIQUE','Unique removal test',1,0,'Removal test fields')");
    const auto created = accounts->createAccount(0, AccountFlags(true, true, true, false), f.client, "user-uuid",
        {{"A", {true}}}, {{"USERNAME", "removal-login"}, {"REMOVAL_UNIQUE", "reusable-value"}});
    require(created.success, "Create removable account");
    const auto &uuid = created.accountUUID;
    require(f.identity->applicationRoles->createRole(f.client, "user-uuid", "A", "REMOVAL_ROLE", "Removal test"), "Create removal role");
    require(f.identity->applicationRoles->addAccountToRole(f.client, "user-uuid", "A", "REMOVAL_ROLE", uuid), "Assign removal role");
    require(f.identity->applicationScopes->createApplicationScope(f.client, "user-uuid", {"A", "REMOVAL_SCOPE", "Removal test"}), "Create removal scope");
    require(f.identity->applicationScopes->addApplicationScopeToAccount(f.client, "user-uuid", {"A", "REMOVAL_SCOPE"}, uuid), "Assign removal scope");
    f.exec("INSERT INTO iam.applications(appName,f_appCreatorAccountUUID,appDescription,apiKey) VALUES"
           "('RemovalOwned','" + uuid + "','Retained application','removal-key')");
    const auto credential = f.identity->authController->createNewCredential(1, "secret", false);
    require(f.identity->authController->changeAccountCredential(f.client, "user-uuid", uuid, credential, 1), "Create removal credential");

    JWT::Token refreshToken;
    refreshToken.setSubject(uuid);
    refreshToken.setJwtId("removal-session");
    refreshToken.setIssuedAt(time(nullptr));
    refreshToken.setExpirationTime(time(nullptr) + 3600);
    refreshToken.setClaim("app", "A");
    refreshToken.setClaim("type", "refresher");
    refreshToken.setClaim("slotIds", boost::json::array{1});
    f.identity->authController->insertApplicationAccountAccessAuthLog(uuid, "A", 1, f.client,
        "removal-session", "removal-access", time(nullptr) + 300, time(nullptr) + 3600);
    const auto signedRefresh = f.jwt->signFromToken(refreshToken, false);
    require(!refresh(f, signedRefresh).hasError(), "Removable account cannot refresh before deletion");
    const auto dashboardBefore = f.identity->getAdminDashboard();
    require(dashboardBefore.has_value(), "Read dashboard before removal");

    // A failed detail purge must restore the flag and must not record a successful removal.
    f.exec("CREATE TRIGGER iam.reject_account_detail_removal BEFORE DELETE ON accountDetailValues "
           "WHEN OLD.f_accountUUID='" + uuid + "' BEGIN SELECT RAISE(ABORT,'Forced detail deletion failure'); END");
    require(!accounts->removeAccount(f.client, "user-uuid", uuid), "Detail purge failure reported success");
    require(accounts->doesAccountExist(uuid) && accounts->getAccountUUIDByAccountName("removal-login") == uuid,
        "Failed removal did not restore the account and login");
    require(!f.sql.qSelectSingleRow("SELECT id FROM logs.securityEvents_accounts WHERE f_accountUUID='" + uuid +
        "' AND eventDescription='Account removed'", {}, {}), "Failed removal left a success audit event");
    f.exec("DROP TRIGGER iam.reject_account_detail_removal");

    require(accounts->removeAccount(f.client, "user-uuid", uuid), "Soft deletion failed");
    require(f.sql.qSelectSingleRow("SELECT accountUUID FROM iam.accounts WHERE accountUUID='" + uuid +
        "' AND isDeleted=1 AND isEnabled=1 AND isAdmin=1", {}, {}), "Account row or original flags were erased");
    require(!f.sql.qSelectSingleRow("SELECT f_accountUUID FROM iam.accountDetailValues WHERE f_accountUUID='" + uuid + "'", {}, {}),
        "Deleted account retained detail values");
    for (const std::string table : {"accountCredentials", "applicationAccounts", "applicationRolesAccounts", "applicationScopeAccounts", "accountsActivationToken"})
    {
        require(f.sql.qSelectSingleRow("SELECT f_accountUUID FROM iam." + table + " WHERE f_accountUUID='" + uuid + "'", {}, {}),
            "Soft deletion erased related records: " + table);
    }
    require(f.identity->applications->doesApplicationExist("RemovalOwned"), "Deleting the owner erased its application");
    require(f.sql.qSelectSingleRow("SELECT id FROM logs.applicationAccess_accountSessions WHERE f_accountUUID='" + uuid + "'", {}, {}),
        "Soft deletion erased session history");
    require(f.sql.qSelectSingleRow("SELECT id FROM logs.securityEvents_accounts WHERE f_accountUUID='" + uuid +
        "' AND eventDescription='Account removed'", {}, {}), "Missing removal audit event");

    require(!accounts->doesAccountExist(uuid) && !accounts->getAccountDetails(uuid, AccountDetailsToShow::ALL), "Deleted account remains available");
    require(accounts->getAccountDetailFieldValues(uuid).empty() && accounts->getAccountNamesByAccountUUID(uuid).empty() &&
        !accounts->getAccountUUIDByAccountName("removal-login"), "Deleted identity remains readable");
    require(accounts->listAccounts().count(uuid) == 0 && accounts->listAdminAccounts().count(uuid) == 0, "Deleted account remains listed");
    require(!accounts->getAccountFlags(uuid).enabled && !accounts->getAccountFlags(uuid).admin, "Deleted account retained usable flags");
    require(!f.identity->applications->validateApplicationAccount("A", uuid) && !f.identity->applications->isApplicationAdmin("A", uuid),
        "Deleted account retained application access");
    require(f.identity->applications->listApplicationAccounts("A").count(uuid) == 0 &&
        f.identity->applications->listApplicationAdmins("A").count(uuid) == 0 &&
        f.identity->applications->listAccountApplications(uuid).empty() &&
        f.identity->applications->listAccountApplicationsFullInfo(uuid).empty() &&
        f.identity->applicationRoles->getApplicationRoleAccounts("A", "REMOVAL_ROLE").empty() &&
        f.identity->applicationScopes->listAccountsOnApplicationScope({"A", "REMOVAL_SCOPE"}).empty(), "Deleted membership remains listed");
    require(accounts->getAccountApplicationRoles("A", uuid).empty() &&
        f.identity->applicationScopes->getAccountUsableApplicationScopes("A", uuid).empty() &&
        !f.identity->applicationScopes->validateAccountApplicationScope(uuid, {"A", "REMOVAL_SCOPE"}), "Deleted account retained usable permissions");
    require(refresh(f, signedRefresh).hasError(), "Deleted account renewed a session");
    const boost::json::object historyFilters{{"start", 0}, {"length", 10}, {"accountUUID", uuid}};
    const auto current = f.identity->searchAdminLogs("current", historyFilters);
    const auto history = f.identity->searchAdminLogs("history", historyFilters);
    require(current && current->at("data").as_array().empty() && history && !history->at("data").as_array().empty(),
        "Deleted account session history was erased or remains listed as current");
    require(f.identity->authController->authenticateCredential(f.client, uuid, "secret", 1) == AuthenticationResult::INVALID_ACCOUNT,
        "Deleted account authenticated using retained credentials");
    require(accounts->updateAccountDetailFieldValues(f.client, "user-uuid", uuid, {{"USERNAME", "revived-login"}}, true).status !=
        UpdateAccountDetailFieldValuesResult::Status::SUCCESS, "Deleted account regained details through profile update");
    require(!accounts->changeAccountDetails(f.client, "user-uuid", uuid, {{"USERNAME", "revived-login"}}, true),
        "Deleted account regained details through detail reset");

    boost::json::object filters{{"start", 0}, {"length", 10}, {"search", boost::json::object{{"value", uuid}}}};
    require(accounts->searchAccounts(filters).as_object().at("data").as_array().empty(), "Directory found a deleted UUID");
    filters["search"] = boost::json::object{{"value", "A"}};
    const auto applications = f.identity->applications->searchApplications(filters);
    const auto &rows = applications.as_object().at("data").as_array();
    const auto app = std::find_if(rows.begin(), rows.end(), [](const boost::json::value &row) {
        return DataFormat::JSON::ASSTRING(row, "appName", "") == "A";
    });
    require(app != rows.end() && DataFormat::JSON::ASUINT64(*app, "registeredAccounts", 0) ==
        f.identity->applications->listApplicationAccounts("A").size(), "Directory counted deleted application members");
    const auto dashboardAfter = f.identity->getAdminDashboard();
    require(dashboardAfter && dashboardAfter->at("accounts").as_object().at("total").as_uint64() + 1 ==
        dashboardBefore->at("accounts").as_object().at("total").as_uint64() &&
        dashboardAfter->at("credentials").as_object().at("total").as_uint64() + 1 ==
        dashboardBefore->at("credentials").as_object().at("total").as_uint64() &&
        dashboardAfter->at("sessions").as_object().at("active").as_uint64() + 1 ==
        dashboardBefore->at("sessions").as_object().at("active").as_uint64(), "Dashboard counted deleted identities or their records");

    // Deleted administrators cannot satisfy last-administrator protection.
    require(!accounts->removeAccount(f.client, "user-uuid", "user-uuid") &&
        !accounts->disableAccount(f.client, "user-uuid", "user-uuid"), "Deleted administrator bypassed last-admin protection");
    require(!accounts->removeAccount(f.client, "user-uuid", uuid) && !accounts->removeAccount(f.client, "user-uuid", "missing") &&
        !accounts->removeAccount(f.client, "user-uuid", "00000000-0000-4000-8000-000000000000"), "Invalid removal accepted");
    f.exec("UPDATE iam.accounts SET isAdmin=0 WHERE accountUUID='user-uuid'");
    require(!accounts->hasValidAdminAccount(), "Deleted administrator prevented admin initialization");
    const auto replacement = accounts->createAccount(0, AccountFlags(true, true, false, false), f.client, "user-uuid", {},
        {{"USERNAME", "removal-login"}, {"REMOVAL_UNIQUE", "reusable-value"}});
    require(replacement.success && replacement.accountUUID != uuid && accounts->getAccountUUIDByAccountName("removal-login") == replacement.accountUUID,
        "Deleted account still reserves its login or unique values");
    require(f.identity->initializeDatabase() && !accounts->doesAccountExist(uuid), "Database initialization cleared the deletion flag");
}

/** @brief Keep stored URL templates editable while authentication and monitoring use resolved URLs. */
static void testApplicationURLVariables(Fixture &f)
{
    const auto originalConfig = Globals::pConfig;
    Globals::pConfig.put("AppVars.TestPortalURL", "https://portal.example.test:8443");
    auto *apps = f.identity->applications;
    bool existed = true;
    require(f.identity->initializeApplicationWithScheme("URL_VARIABLES", "%TestPortalURL%", "%TestPortalURL%", 1, &existed) && !existed,
            "Initialize application with a URL template");
    require(apps->getApplicationDescription("URL_VARIABLES") == "%TestPortalURL%", "Expanded a non-URL database field");
    require(apps->getApplicationCallbackURI("URL_VARIABLES", false) == "%TestPortalURL%/auth/api/v1/callback" &&
            apps->getWebLoginDefaultRedirectURIForApplication("URL_VARIABLES", false) == "%TestPortalURL%/" &&
            apps->listWebLoginOriginUrlsFromApplication("URL_VARIABLES", false).count("%TestPortalURL%") == 1 &&
            apps->listWebLoginAllowedRedirectURIsFromApplication("URL_VARIABLES", false).count("%TestPortalURL%/") == 1,
            "Initialization resolved templates before storing them");
    require(apps->getApplicationCallbackURI("URL_VARIABLES") == "https://portal.example.test:8443/auth/api/v1/callback" &&
            apps->getWebLoginDefaultRedirectURIForApplication("URL_VARIABLES") == "https://portal.example.test:8443/" &&
            apps->listWebLoginOriginUrlsFromApplication("URL_VARIABLES").count("https://portal.example.test:8443") == 1 &&
            apps->listWebLoginAllowedRedirectURIsFromApplication("URL_VARIABLES").count("https://portal.example.test:8443/") == 1,
            "Runtime URL reads did not resolve AppVars");

    const auto dashboard = f.identity->getAdminDashboard();
    require(dashboard.has_value(), "Read dashboard before URL change");
    const auto httpBefore = dashboard->at("configuration").as_object().at("applicationsWithHttpUrls").as_uint64();
    Globals::pConfig.put("AppVars.TestPortalURL", "http://changed.example.test");
    require(apps->getApplicationCallbackURI("URL_VARIABLES") == "http://changed.example.test/auth/api/v1/callback",
            "Runtime URL retained the old AppVars value");
    const auto changedDashboard = f.identity->getAdminDashboard();
    require(changedDashboard && changedDashboard->at("configuration").as_object().at("applicationsWithHttpUrls").as_uint64() == httpBefore + 1,
            "Dashboard missed HTTP URLs stored as templates");

    // Raw reads round-trip through administrative updates without losing the foreign-key target.
    const auto storedRedirect = apps->getWebLoginDefaultRedirectURIForApplication("URL_VARIABLES", false);
    require(apps->updateWebLoginDefaultRedirectURIForApplication(f.client, "user-uuid", "URL_VARIABLES", storedRedirect),
            "Stored default redirect could not be selected again");
    require(apps->addWebLoginAllowedRedirectURIToApplication(f.client, "user-uuid", "URL_VARIABLES", "https://literal.test/%2F?q=%UNKNOWN%") &&
            apps->listWebLoginAllowedRedirectURIsFromApplication("URL_VARIABLES").count("https://literal.test/%2F?q=%UNKNOWN%") == 1,
            "Literal URL encoding or unknown placeholders changed");
    require(apps->removeWebLoginAllowedRedirectURIToApplication(f.client, "user-uuid", "URL_VARIABLES", storedRedirect) &&
            apps->listWebLoginAllowedRedirectURIsFromApplication("URL_VARIABLES", false).count(storedRedirect) == 0,
            "Could not remove a redirect template");
    require(apps->removeWebLoginOriginURLToApplication(f.client, "user-uuid", "URL_VARIABLES", "%TestPortalURL%") &&
            apps->listWebLoginOriginUrlsFromApplication("URL_VARIABLES", false).empty(), "Could not remove an origin template");
    require(apps->removeApplication(f.client, "user-uuid", "URL_VARIABLES"), "Remove URL test application");
    Globals::pConfig = originalConfig;
}

/** @brief Exercise managed includes, strict saves, restart tracking and API authorization. */
static void testGlobalSettings(Fixture &f)
{
    namespace fs = std::filesystem;
    char directoryTemplate[] = "/tmp/ufastauthd3-settings-XXXXXX";
    const auto directory = mkdtemp(directoryTemplate);
    require(directory != nullptr, "Create isolated global configuration directory");
    const fs::path root(directory);
    const auto file = (root / "ufastauthd3.conf").string();
    const auto generated = root / "global-settings.generated.conf";
    std::ofstream(file) << "AppVars { DeploymentValue untouched }\n"
                         "UserInfo { DisplayFormat \"{{FIRSTNAME}} - {{USERNAME}}\" }\n"
                         "ResourceMonitor { SamplesPerSeries 42 }\n";
    const auto original = Globals::pConfig;
    GlobalSettings::prepare(file);
    GlobalSettings::prepare(file);
    boost::property_tree::ptree config;
    boost::property_tree::read_info(file, config);
    require(config.count("GlobalSettings") == 1, "Managed include was duplicated");
    Globals::globalSettings.initialize(file, config);
    require(config.get<int>("ResourceMonitor.SamplesPerSeries") == 42, "Existing monitor setting was not imported");
    const auto initial = Globals::globalSettings.snapshot();
    require(!initial.at("restartRequired").as_bool(), "Initial settings require a restart");
    boost::json::object values;
    for (const auto &entry : initial.at("settings").as_array())
    {
        values[entry.at("key").as_string()] = entry.at("value");
    }
    const auto initialValues = values;
    values["ResourceMonitor.SamplesPerSeries"] = 57;
    values["ResourceMonitor.Enabled"] = false;
    values["UserInfo.DisplayFormat"] = "Quoted \"name\" \\ {{USERNAME}} – user";
    boost::json::value update = boost::json::object{{"revision", initial.at("revision")}, {"values", values}};
    const auto changed = Globals::globalSettings.update(update);
    require(changed.at("restartRequired").as_bool(), "Saved settings did not mark restart pending");
    require(config.get<int>("ResourceMonitor.SamplesPerSeries") == 42, "Save changed running configuration");
    struct stat mode{};
    require(stat(generated.c_str(), &mode) == 0 && (mode.st_mode & 0777) == 0600, "Generated configuration is not private");
    boost::property_tree::ptree persisted;
    boost::property_tree::read_info(generated.string(), persisted);
    require(!persisted.get_child_optional("AppVars") && persisted.size() == 1, "Generated configuration contains deployment variables");
    require(persisted.get<std::string>("GlobalSettings.UserInfo.DisplayFormat") == values.at("UserInfo.DisplayFormat").as_string(),
            "Display format did not round-trip INFO quoting and Unicode");
    try
    {
        Globals::globalSettings.update(update);
        require(false, "Stale settings update was accepted");
    }
    catch (const std::logic_error &)
    {
    }
    update.as_object()["revision"] = changed.at("revision");
    for (const auto &invalid : {boost::json::value(0), boost::json::value(3001), boost::json::value(1.5),
                               boost::json::value("50"), boost::json::value(true), boost::json::value(nullptr)})
    {
        update.at("values").as_object()["ResourceMonitor.SamplesPerSeries"] = invalid;
        try
        {
            Globals::globalSettings.update(update);
            require(false, "Invalid monitor setting was accepted");
        }
        catch (const std::invalid_argument &)
        {
        }
    }
    update.at("values").as_object() = values;
    update.at("values").as_object()["AppVars.DeploymentValue"] = "changed";
    try
    {
        Globals::globalSettings.update(update);
        require(false, "AppVars were accepted by global settings");
    }
    catch (const std::invalid_argument &)
    {
    }
    update.at("values").as_object() = values;
    for (const auto &invalid : {std::string(""), std::string(513, 'x'), std::string("line\nbreak"), std::string("null\0byte", 9)})
    {
        update.at("values").as_object()["UserInfo.DisplayFormat"] = invalid;
        try
        {
            Globals::globalSettings.update(update);
            require(false, "Invalid display format was accepted");
        }
        catch (const std::invalid_argument &)
        {
        }
    }
    update.at("values").as_object() = values;
    const auto beforeFailure = Globals::globalSettings.snapshot();
    fs::rename(root, root.string() + "-unavailable");
    bool writeFailed = false;
    try
    {
        Globals::globalSettings.update(update);
    }
    catch (const std::runtime_error &)
    {
        writeFailed = true;
    }
    require(writeFailed, "Write to an unavailable configuration directory succeeded");
    fs::rename(root.string() + "-unavailable", root);
    require(Globals::globalSettings.snapshot() == beforeFailure, "Failed write changed saved values or revision");
    // Reverting to startup values must remove the restart warning.
    update.at("values").as_object() = initialValues;
    require(!Globals::globalSettings.update(update).at("restartRequired").as_bool(), "Reverting settings left restart pending");
    update.as_object()["revision"] = Globals::globalSettings.snapshot().at("revision");
    update.at("values").as_object() = values;
    Globals::globalSettings.update(update);
    boost::property_tree::ptree reloaded;
    boost::property_tree::read_info(file, reloaded);
    GlobalSettings afterRestart;
    afterRestart.initialize(file, reloaded);
    require(reloaded.get<int>("ResourceMonitor.SamplesPerSeries") == 57 && !reloaded.get<bool>("ResourceMonitor.Enabled"),
            "Restart failed to apply saved settings over original configuration");
    require(reloaded.get<std::string>("AppVars.DeploymentValue") == "untouched", "Startup changed AppVars");
    require(!afterRestart.snapshot().at("restartRequired").as_bool(), "Restart retained pending status");
    try
    {
        afterRestart.update(update);
        require(false, "An editor from the previous process generation was accepted");
    }
    catch (const std::logic_error &)
    {
    }
    const fs::path relocated(root.string() + "-relocated");
    fs::copy(root, relocated, fs::copy_options::recursive);
    const auto relocatedFile = (relocated / "ufastauthd3.conf").string();
    GlobalSettings::prepare(relocatedFile);
    boost::property_tree::ptree relocatedConfig;
    boost::property_tree::read_info(relocatedFile, relocatedConfig);
    require(relocatedConfig.count("GlobalSettings") == 1 &&
        relocatedConfig.get<int>("GlobalSettings.ResourceMonitor.SamplesPerSeries") == 57,
        "Relocated configuration lost or duplicated managed settings");
    fs::remove_all(relocated);


    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    request.explicitInputJSON = &update;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    int restarts = 0;
    Globals::globalSettings.setRestartHandler([&restarts] { ++restarts; });
    for (const auto &[method, endpoint] : std::vector<std::pair<Method, std::string>>{
        {Method::_GET, "getGlobalSettings"}, {Method::_PUT, "updateGlobalSettings"}, {Method::_POST, "restartService"}})
    {
        const std::set<std::string> scopes{method == Method::_GET ? "CONFIG_READ" : "CONFIG_WRITE"};
        APIReturn response;
        require(endpoints->handleEndpoint(method, endpoint, request, scopes, false, {}, &response) ==
            Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Anonymous global settings access accepted");
        const std::set<std::string> wrongScope{method == Method::_GET ? "CONFIG_WRITE" : "CONFIG_READ"};
        require(endpoints->handleEndpoint(method, endpoint, request, wrongScope, false, authenticated, &response) ==
            Endpoints::HandleResult::INVALID_SCOPE, "Global settings access with wrong scope accepted");
        if (method == Method::_PUT)
        {
            update.as_object()["revision"] = Globals::globalSettings.snapshot().at("revision");
        }
        if (method == Method::_POST)
        {
            update = boost::json::object{{"confirm", false}};
            require(endpoints->handleEndpoint(method, endpoint, request, scopes, false, authenticated, &response) ==
                Endpoints::HandleResult::SUCCESS, "Dispatch unconfirmed restart");
            require(response.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST && restarts == 0,
                    "Unconfirmed restart was scheduled");
            update = boost::json::object{{"confirm", true}};
        }
        require(endpoints->handleEndpoint(method, endpoint, request, scopes, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized global settings operation failed: " + endpoint);
    }
    require(restarts == 1 && !Globals::globalSettings.requestRestart(), "Multiple restarts were queued");
    Globals::globalSettings.restartFailed();
    Globals::globalSettings.setRestartHandler(nullptr);
    fs::remove_all(root);
    Globals::pConfig = original;
}

/** @brief Check that direct API callers cannot bypass configured password strength rules. */
static void testRegistrationPasswordPolicy()
{
    boost::json::value rules = boost::json::object{
        {"enabled", true}, {"minLength", 10}, {"maxLength", 40}, {"requireUppercase", true}, {"minUppercase", 1},
        {"requireLowercase", true}, {"minLowercase", 1}, {"requireDigits", true}, {"minDigits", 1},
        {"requireSpecial", true}, {"minSpecial", 1}, {"specialCharacters", "!?"}, {"minUniqueChars", 6},
        {"maxConsecutiveChars", 2}, {"maxSameCharPercentage", 40}, {"disallowUsername", true},
        {"disallowCommonPasswords", true}, {"disallowSequential", true}, {"maxSequentialCount", 3}};
    require(RegistrationPolicy::validPassword("Unique!9Secret", rules, {"alice"}), "Valid registration password rejected");
    for (const std::string password : {"short", "onlylowercase!9", "ONLYUPPERCASE!9", "MissingDigits!", "MissingSpecial9",
                                     "Unique!9Secretabc", "Alice!9Secret", "ToooolongRepeated!9"})
    {
        require(!RegistrationPolicy::validPassword(password, rules, {"alice"}), "Weak registration password accepted: " + password);
    }
    require(!RegistrationPolicy::validPassword("password", boost::json::object{{"enabled", true}, {"disallowCommonPasswords", true}}, {}),
        "Common password accepted by the server");
    require(RegistrationPolicy::validPassword("Unicode☃!9Safe", rules, {"alice"}), "Unicode password rejected");
}

/** @brief Exercise public registration gates, persistence, duplicate handling and admin confirmation. */
static void testRegistration(Fixture &f)
{
    const auto original = Globals::pConfig;
    Globals::pConfig.put("LoginPortal.Registration.AllowSelfRegistration", false);
    require(f.call(Method::_POST, "getRegistrationChallenge", {}).getHTTPResponseCode() == Status::Code::S_403_FORBIDDEN,
        "Disabled registration issued a challenge");
    require(f.call(Method::_POST, "registerAccount", {}).hasError(), "Disabled registration created an account");
    Globals::pConfig.put("LoginPortal.Registration.AllowSelfRegistration", true);
    Globals::pConfig.put("LoginPortal.Registration.AttemptDelaySeconds", 1);
    Globals::pConfig.put("LoginPortal.Registration.AutoConfirm", false);
    f.exec("UPDATE iam.accountDetailFields SET isOptionalField=0,isUnique=1 WHERE fieldName='USERNAME'");
    f.exec("INSERT INTO iam.accountDetailFields(fieldName,fieldDescription,isUnique,isOptionalField,fieldType,orderPriority,f_groupName) "
           "VALUES('EMAIL','Email',1,0,'EMAIL',1,'Test fields')");
    f.exec("INSERT INTO iam.accountDetailValues(f_accountUUID,f_fieldName,value) VALUES('user-uuid','EMAIL','taken@example.test')");
    f.exec("INSERT INTO iam.applications(appName,f_appCreatorAccountUUID,appDescription,apiKey) VALUES('IAM_USRPORTAL','user-uuid','User portal','user')");
    require(f.identity->applications->getApplicationAttributes(IAM_USRPORTAL_APPNAME)->enrollOnRegistration,
        "Legacy User Portal did not inherit automatic registration enrollment");
    f.exec("INSERT INTO iam.applicationRoles(f_appName,roleName) VALUES('IAM_USRPORTAL','GENERIC_USER'),('A','MEMBER')");
    f.exec("INSERT INTO iam.authenticationSchemes(schemeId,description) VALUES(2,'Required registration factors')");
    f.exec("UPDATE iam.authenticationSlots SET function=4,strengthJSONValidator='{\"enabled\":true,\"minLength\":8}' WHERE slotId=2");
    f.exec("INSERT INTO iam.authenticationSlots(slotId,description,function,strengthJSONValidator) VALUES(7,'Authenticator',5,'{}')");
    f.exec("INSERT INTO iam.authenticationSchemeUsedSlots(f_schemeId,f_slotId,orderPriority,optional) VALUES(2,2,0,0),(2,7,1,0)");
    f.exec("INSERT INTO iam.applicationActivities(f_appName,activityName,description,defaultSchemeId) VALUES('A','LOGIN','Login',2)");
    auto attributes = *f.identity->applications->getApplicationAttributes("A");
    attributes.enrollOnRegistration = true;
    attributes.defaultRegistrationRole = "MEMBER";
    require(f.identity->applications->updateApplicationAttributes(f.client, "user-uuid", "A", attributes), "Save registration application defaults");
    require(f.identity->applications->getApplicationAttributes("A")->defaultRegistrationRole == "MEMBER", "Registration defaults did not persist");
    attributes.defaultRegistrationRole = "missing";
    require(!f.identity->applications->updateApplicationAttributes(f.client, "user-uuid", "A", attributes), "Nonexistent registration role accepted");

    require(f.call(Method::_GET, "getRegistrationData", {}).hasError(), "Registration schema leaked before verification");
    require(f.call(Method::_POST, "registerAccount", {}).hasError(), "Registration accepted no JWT");
    auto challenge = f.call(Method::_POST, "getRegistrationChallenge", {});
    const std::string challengeId(DataFormat::JSON::ASSTRING(*challenge.responseJSON(), "challengeId", ""));
    const std::string nonce(DataFormat::JSON::ASSTRING(*challenge.responseJSON(), "nonce", ""));
    require(!challengeId.empty(), "Registration challenge not issued");
    require(f.call(Method::_POST, "solveRegistrationChallenge", boost::json::object{{"challengeId", challengeId}, {"solution", "invalid"}}).hasError(),
        "Invalid proof of work accepted");
    const unsigned difficulty = DataFormat::JSON::ASUINT(*challenge.responseJSON(), "difficulty", 0);
    std::string solution;
    for (uint64_t candidate = 0; ; ++candidate)
    {
        solution = std::to_string(candidate);
        if (Core::Helpers::Crypto::calcSHA256(nonce + ":" + solution).compare(0, difficulty, std::string(difficulty, '0')) == 0)
        {
            break;
        }
    }
    const boost::json::object proof{{"challengeId", challengeId}, {"solution", solution}};
    require(f.call(Method::_POST, "solveRegistrationChallenge", proof, "", "203.0.113.20").hasError(), "Challenge was not bound to its client address");
    auto solved = f.call(Method::_POST, "solveRegistrationChallenge", proof);
    const std::string token(DataFormat::JSON::ASSTRING(*solved.responseJSON(), "registrationToken", ""));
    require(!token.empty() && f.call(Method::_POST, "solveRegistrationChallenge", proof).hasError(), "Challenge was not consumed exactly once");
    JWT::Token grant;
    require(f.jwt->verify(token, &grant) && grant.getAudience() == "IAM_REGISTRATION" && grant.getSubject().empty() && !grant.isAdmin(),
        "Registration JWT is not restricted to registration");
    require(f.call(Method::_GET, "getRegistrationData", {}, token, "203.0.113.20").hasError(), "Registration JWT was not bound to its client address");
    auto schema = f.call(Method::_GET, "getRegistrationData", {}, token);
    require(!schema.hasError() && schema.responseJSON()->at("slots").as_array().size() == 3, "Required factors were not combined across default applications");
    auto wrongPurpose = grant;
    wrongPurpose.setAudience("IAM_LOGINPORTAL");
    require(f.call(Method::_GET, "getRegistrationData", {}, f.jwt->signFromToken(wrongPurpose, false)).hasError(), "Wrong JWT purpose accepted");
    auto expired = grant;
    expired.setExpirationTime(time(nullptr) - 1);
    const std::string expiredToken = f.jwt->signFromToken(expired, false);
    for (const auto &[method, endpoint] : std::vector<std::pair<Method, std::string>>{{Method::_GET, "getRegistrationData"}, {Method::_POST, "registerAccount"}})
    {
        auto expiredResponse = f.call(method, endpoint, {}, expiredToken);
        require(expiredResponse.hasError() && DataFormat::JSON::ASSTRING(*expiredResponse.responseJSON(), "error", "") == "registration_token_expired" &&
            DataFormat::JSON::ASSTRING(*expiredResponse.responseJSON(), "message", "").find("Registration token expired") != std::string::npos,
            "Expired registration JWT did not return an explicit expiration message");
    }
    require(f.change(1, token).hasError(), "Registration JWT changed an existing credential");

    const std::string otpSecret = "JBSWY3DPEHPK3PXP";
    boost::json::value payload = boost::json::object{
        {"fieldValues", boost::json::object{{"USERNAME", "alice"}, {"EMAIL", "new@example.test"}}},
        {"credentials", boost::json::object{
            {"1", boost::json::object{{"password", "Registration!9"}}},
            {"2", boost::json::object{{"password", "AnotherSecret!9"}}},
            {"7", boost::json::object{{"secret", otpSecret}, {"code", Core::Helpers::OTP::TOTP::generateTOTP(otpSecret)}}}}},
        {"flags", boost::json::object{{"admin", true}, {"confirmed", true}}},
        {"applications", boost::json::array{boost::json::object{{"name", "B"}, {"isAppAdmin", true}}}}};
    // A complete attempt always waits; polling cannot reveal availability early.
    auto response = f.call(Method::_POST, "registerAccount", payload, token);
    require(DataFormat::JSON::ASBOOL(*response.responseJSON(), "pending", false), "Registration skipped the attempt delay");
    require(DataFormat::JSON::ASBOOL(*f.call(Method::_POST, "registerAccount", payload, token).responseJSON(), "pending", false), "Early poll bypassed the delay");
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    response = f.call(Method::_POST, "registerAccount", payload, token);
    require(response.getHTTPResponseCode() == Status::Code::S_409_CONFLICT && response.responseJSON()->at("suggestions").as_object().at("USERNAME").is_string(),
        "Duplicate login did not return an alternative");
    const std::string suggested(response.responseJSON()->at("suggestions").at("USERNAME").as_string());
    require(!f.identity->accounts->getAccountUUIDByAccountName(suggested), "Suggested username is already taken");
    payload.as_object().at("fieldValues").as_object()["USERNAME"] = suggested;
    payload.as_object().at("fieldValues").as_object()["EMAIL"] = "taken@example.test";
    const auto delayedAttempt = [&f, &payload, &token]() {
        auto pending = f.call(Method::_POST, "registerAccount", payload, token);
        require(DataFormat::JSON::ASBOOL(*pending.responseJSON(), "pending", false), "Retry skipped its delay");
        std::this_thread::sleep_for(std::chrono::milliseconds(1050));
        return f.call(Method::_POST, "registerAccount", payload, token);
    };
    response = delayedAttempt();
    require(response.getHTTPResponseCode() == Status::Code::S_409_CONFLICT && response.responseJSON()->at("suggestions").as_object().count("EMAIL"),
        "Unique non-login field conflict was not reported");
    payload.as_object().at("fieldValues").as_object()["EMAIL"] = "new@example.test";
    payload.as_object().at("credentials").as_object().at("2").as_object()["password"] = "short";
    response = delayedAttempt();
    require(DataFormat::JSON::ASSTRING(*response.responseJSON(), "error", "") == "weak_password", "Server ignored the password policy");
    payload.as_object().at("credentials").as_object().at("2").as_object()["password"] = "AnotherSecret!9";
    payload.as_object().at("fieldValues").as_object()["INTERNAL"] = "injected";
    require(delayedAttempt().hasError(), "Unknown profile field accepted");
    payload.as_object().at("fieldValues").as_object().erase("INTERNAL");
    response = delayedAttempt();
    require(!response.hasError() && DataFormat::JSON::ASBOOL(*response.responseJSON(), "created", false), "Registration failed: " + boost::json::serialize(*response.responseJSON()));
    const auto account = f.identity->accounts->getAccountUUIDByAccountName(suggested);
    require(account.has_value(), "New account has no login identifier");
    const auto flags = f.identity->accounts->getAccountFlags(*account);
    require(flags.enabled && !flags.confirmed && !flags.admin && !flags.blocked, "Client overrode registration flags");
    require(f.identity->applications->listAccountApplications(*account) == std::set<std::string>{"A", IAM_LOGINPORTAL_APPNAME, IAM_USRPORTAL_APPNAME},
        "Client overrode default application enrollment");
    const auto roles = f.identity->accounts->getAccountApplicationRoles("A", *account);
    require(roles.size() == 1 && roles.begin()->id == "MEMBER" && !f.identity->applications->isApplicationAdmin("A", *account), "Registration assigned incorrect privileges");
    require(f.identity->authController->listUsedAuthenticationSlotsOnAccount(*account) == std::set<uint32_t>{1, 2, 7}, "Registration lost required credentials");
    require(f.call(Method::_POST, "registerAccount", payload, token).hasError(), "Registration token was reused after success");
    auto pendingAccounts = f.identity->accounts->searchAccounts(boost::json::object{{"unconfirmedOnly", true}, {"length", 25}});
    require(pendingAccounts.at("data").as_array().size() == 1 && std::string(pendingAccounts.at("data").as_array().front().at("accountUUID").as_string()) == *account,
        "Unconfirmed queue included confirmed accounts");

    f.exec("UPDATE iam.accounts SET isEnabled=0,isBlocked=1 WHERE accountUUID='" + *account + "'");
    auto adminEndpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(adminEndpoints);
    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    boost::json::value confirmation = boost::json::object{{"accountUUID", *account}};
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    request.explicitInputJSON = &confirmation;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    require(adminEndpoints->handleEndpoint(Method::_POST, "confirmAccount", request, {"ACCOUNT_MODIFY"}, false, {}, &response) == Endpoints::HandleResult::AUTHENTICATION_REQUIRED,
        "Anonymous confirmation accepted");
    require(adminEndpoints->handleEndpoint(Method::_POST, "confirmAccount", request, {"ACCOUNT_READ"}, false, authenticated, &response) == Endpoints::HandleResult::INVALID_SCOPE,
        "Read-only account scope confirmed an account");
    require(adminEndpoints->handleEndpoint(Method::_POST, "confirmAccount", request, {"ACCOUNT_MODIFY"}, false, authenticated, &response) == Endpoints::HandleResult::SUCCESS && !response.hasError(),
        "Administrator could not confirm the registered account");
    const auto approvedFlags = f.identity->accounts->getAccountFlags(*account);
    require(approvedFlags.confirmed && !approvedFlags.enabled && approvedFlags.blocked && !approvedFlags.admin,
        "Confirmation changed unrelated flags or was not saved");
    require(f.identity->accounts->searchAccounts(boost::json::object{{"unconfirmedOnly", true}, {"length", 25}}).at("data").as_array().empty(), "Confirmed account remained in pending queue");

    challenge = f.call(Method::_POST, "getRegistrationChallenge", {});
    const std::string secondNonce(DataFormat::JSON::ASSTRING(*challenge.responseJSON(), "nonce", ""));
    for (uint64_t candidate = 0; ; ++candidate)
    {
        solution = std::to_string(candidate);
        if (Core::Helpers::Crypto::calcSHA256(secondNonce + ":" + solution).compare(0, difficulty, std::string(difficulty, '0')) == 0)
        {
            break;
        }
    }
    solved = f.call(Method::_POST, "solveRegistrationChallenge", boost::json::object{
        {"challengeId", DataFormat::JSON::MEMBER_OR_NULL(*challenge.responseJSON(), "challengeId")}, {"solution", solution}});
    const std::string secondToken(DataFormat::JSON::ASSTRING(*solved.responseJSON(), "registrationToken", ""));
    require(!secondToken.empty(), "Second registration grant missing");
    Globals::pConfig.put("LoginPortal.Registration.AutoConfirm", true);
    payload.as_object().at("fieldValues").as_object()["USERNAME"] = "automatic-confirmation";
    payload.as_object().at("fieldValues").as_object()["EMAIL"] = "automatic@example.test";
    payload.as_object().at("credentials").as_object().at("7").as_object()["code"] = Core::Helpers::OTP::TOTP::generateTOTP(otpSecret);
    Globals::pConfig.put("LoginPortal.Registration.AttemptDelaySeconds", 10);
    response = f.call(Method::_POST, "registerAccount", payload, secondToken);
    require(DataFormat::JSON::ASUINT(*response.responseJSON(), "retryAfterSeconds", 0) == 10, "Configured 10-second delay ignored");
    Globals::pConfig.put("LoginPortal.Registration.AttemptDelaySeconds", 1);
    payload.as_object().at("fieldValues").as_object().erase("EMAIL");
    response = f.call(Method::_POST, "registerAccount", payload, secondToken);
    require(DataFormat::JSON::ASBOOL(*response.responseJSON(), "pending", false), "Changing fields bypassed the delay");
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    response = f.call(Method::_POST, "registerAccount", payload, secondToken);
    require(DataFormat::JSON::ASSTRING(*response.responseJSON(), "error", "") == "required_field", "Missing required field accepted");
    payload.as_object().at("fieldValues").as_object()["EMAIL"] = "automatic@example.test";
    response = f.call(Method::_POST, "registerAccount", payload, secondToken);
    require(DataFormat::JSON::ASBOOL(*response.responseJSON(), "pending", false), "Automatic confirmation skipped attempt delay");
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    response = f.call(Method::_POST, "registerAccount", payload, secondToken);
    const auto automatic = f.identity->accounts->getAccountUUIDByAccountName("automatic-confirmation");
    require(!response.hasError() && automatic && f.identity->accounts->getAccountFlags(*automatic).confirmed, "Automatic confirmation ignored");
    for (const auto &[slot, password] : std::map<uint32_t, std::string>{{1, "Registration!9"}, {2, "AnotherSecret!9"}})
    {
        require(f.identity->authController->authenticateCredential(f.client, *automatic, password, slot) == AuthenticationResult::AUTHENTICATED,
            "Initial registration password does not authenticate");
    }
    for (unsigned i = 0; i < 4; ++i)
    {
        require(!f.call(Method::_POST, "getRegistrationChallenge", {}).hasError(), "Challenge quota rejected an allowed request");
    }
    require(f.call(Method::_POST, "getRegistrationChallenge", {}).getHTTPResponseCode() == Status::Code::S_429_TOO_MANY_REQUESTS,
        "Challenge quota could be bypassed by completing registrations");

    // A failed credential insert must roll back the whole new account, including unique identifiers.
    auto credential = f.identity->authController->createNewCredential(1, "RollbackSecret!9", false);
    const auto count = f.identity->accounts->listAccounts().size();
    const auto failed = f.identity->accounts->createAccount(0, AccountFlags(true, true, false, false), f.client, "", {},
        {{"USERNAME", "rollback-registration"}}, {{1, credential}, {9999, credential}});
    require(!failed.success && f.identity->accounts->listAccounts().size() == count && !f.identity->accounts->getAccountUUIDByAccountName("rollback-registration"),
        "Failed registration left a partial account");
    Globals::pConfig = original;
}

/** @brief Reject incomplete administrator-created accounts before inserting any account data. */
static void testAdminAccountRequiredFields(Fixture &f)
{
    auto *accounts = f.identity->accounts;
    for (const std::string name : {"ADMIN_REQUIRED_TEXT", "ADMIN_REQUIRED_CHECK"})
    {
        AccountDetailField field;
        field.groupName = "Test fields";
        field.isOptionalField = false;
        field.fieldType = name == "ADMIN_REQUIRED_CHECK" ? "CHECKBOX" : "TEXTAREA";
        field.extendedAttributes = boost::json::object{{"security", boost::json::object{{"canUserView", true}}}};
        require(accounts->createAccountDetailField(f.client, "user-uuid", name, field), "Create required admin field");
    }
    auto endpoints = std::make_shared<Endpoints>();
    AdminPortal_Endpoints::addEndpoints(endpoints);
    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    boost::json::value input = boost::json::object{
        {"secretTempPass", "AdminPassword!9"}, {"slotId", 1},
        {"applications", boost::json::array{boost::json::object{{"name", IAM_USRPORTAL_APPNAME}}}}};
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    request.explicitInputJSON = &input;
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    const auto before = accounts->listAccounts().size();

    // Missing arrays, omitted fields, empty strings and nonstring values must all fail without a partial account.
    const boost::json::object unchecked{{"name", "ADMIN_REQUIRED_CHECK"}, {"value", "false"}};
    for (const auto &values : std::vector<boost::json::value>{
        nullptr, boost::json::array{},
        boost::json::array{unchecked},
        boost::json::array{boost::json::object{{"name", "ADMIN_REQUIRED_TEXT"}, {"value", "Profile details"}}},
        boost::json::array{unchecked, boost::json::object{{"name", "ADMIN_REQUIRED_TEXT"}, {"value", ""}}},
        boost::json::array{unchecked, boost::json::object{{"name", "ADMIN_REQUIRED_TEXT"}, {"value", nullptr}}},
        boost::json::array{unchecked, boost::json::object{{"name", "ADMIN_REQUIRED_TEXT"}, {"value", 123}}}})
    {
        input.as_object()["fieldValues"] = values;
        APIReturn response;
        require(endpoints->handleEndpoint(Method::_POST, "createAccount", request, {"ACCOUNT_MODIFY"}, false, authenticated, &response) ==
            Endpoints::HandleResult::SUCCESS, "Dispatch admin account creation");
        require(response.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST &&
            DataFormat::JSON::ASSTRING(*response.responseJSON(), "error", "") == "required_field", "Incomplete admin account accepted");
        require(accounts->listAccounts().size() == before, "Required-field rejection left a partial account");
    }

    // A required boolean may legitimately be false; optional fields can remain absent.
    input.as_object()["fieldValues"] = boost::json::array{
        boost::json::object{{"name", "USERNAME"}, {"value", "admin-created-required-test"}},
        boost::json::object{{"name", "ADMIN_REQUIRED_TEXT"}, {"value", "Required profile detail"}},
        boost::json::object{{"name", "ADMIN_REQUIRED_CHECK"}, {"value", "false"}}};
    APIReturn response;
    require(endpoints->handleEndpoint(Method::_POST, "createAccount", request, {"ACCOUNT_MODIFY"}, false, authenticated, &response) ==
        Endpoints::HandleResult::SUCCESS && !response.hasError(), "Complete admin account rejected: " + boost::json::serialize(*response.responseJSON()));
    const auto account = accounts->getAccountUUIDByAccountName("admin-created-required-test");
    require(account && accounts->listAccounts().size() == before + 1, "Complete admin account was not created");
    const auto stored = accounts->getAccountDetailFieldValues(*account);
    require(stored.at("ADMIN_REQUIRED_TEXT").value == "Required profile detail" && stored.at("ADMIN_REQUIRED_CHECK").value == "false",
        "Required admin details were not persisted");
}

/** @brief Generate persistent OS keys once, including concurrent starts and unsafe-file rejection. */
static void testPINKeyInitialization()
{
    const auto directory = std::filesystem::path("/tmp") / ("ufastauthd3-pin-init-" + Core::Helpers::Random::createUUIDv4());
    const auto path = directory / "private" / "v1.key";
    boost::property_tree::ptree config;
    config.put("activeKeyId", "v1");
    config.put("keys.v1", path.string());
    config.put("keys.old", (directory / "old.key").string());
    config.put("memoryKiB", 19456);
    config.put("iterations", 2);
    PinCrypto::configure(config);
    std::atomic<unsigned> initialized{0};
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < 8; ++i)
    {
        threads.emplace_back([&] {
            if (PinCrypto::ensureActiveKey())
            {
                ++initialized;
            }
        });
    }
    for (auto &thread : threads)
    {
        thread.join();
    }
    require(initialized == 8, "Concurrent starts initialize one complete PIN key");
    require(std::filesystem::file_size(path) == 32 && !std::filesystem::exists(directory / "old.key"),
        "Create exactly 256 bits for the active key only");
    struct stat info{};
    require(stat(path.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600, "Generated PIN key permissions");
    require(stat(path.parent_path().c_str(), &info) == 0 && (info.st_mode & 0777) == 0700, "Generated PIN key directory permissions");
    const auto record = PinCrypto::create("user-uuid", "0007");
    require(!record.empty(), "Generated OS key supports PIN creation");
    require(PinCrypto::ensureActiveKey(), "Existing PIN key survives initialization");
    bool needsRehash = false;
    require(PinCrypto::verify("user-uuid", "0007", record, needsRehash), "Restart preserves the existing key bytes");
    chmod(path.c_str(), 0644);
    require(!PinCrypto::ensureActiveKey() && stat(path.c_str(), &info) == 0 && (info.st_mode & 0777) == 0644,
        "Unsafe existing key is rejected without permission changes");
    chmod(path.c_str(), 0600);
    require(PinCrypto::verify("user-uuid", "0007", record, needsRehash), "Unsafe-file rejection never overwrites an existing key");
    {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file << "bad";
    }
    require(!PinCrypto::ensureActiveKey() && std::filesystem::file_size(path) == 3, "Malformed existing key is never replaced");
    std::filesystem::remove(path);
#ifndef WIN32
    std::filesystem::create_symlink(directory / "missing-target", path);
    require(!PinCrypto::ensureActiveKey() && !std::filesystem::exists(directory / "missing-target"), "Reject dangling key symlinks");
    std::filesystem::remove(path);
#endif
    config.put("memoryKiB", "invalid");
    PinCrypto::configure(config);
    require(!PinCrypto::ensureActiveKey() && !std::filesystem::exists(path), "Invalid KDF settings cannot initialize a key");
    config.put("memoryKiB", 19456);
    config.put("activeKeyId", "../invalid");
    PinCrypto::configure(config);
    require(!PinCrypto::ensureActiveKey(), "Invalid key identifier cannot initialize a file");
    PinCrypto::configure({});
    require(!PinCrypto::ensureActiveKey(), "Unconfigured key path fails securely");
    std::filesystem::remove_all(directory);
}

/** @brief Reject insecure PIN requests before authentication and allow the same operations over HTTPS. */
static void testPINTransport(Fixture &f)
{
    auto *controller = f.identity->authController;
    const auto slot = controller->createAuthenticationSlot(f.client, "user-uuid",
        AuthenticationSlotDetails("Transport PIN", HashFunction::PIN, boost::json::object{}, 0, 0, false));
    require(slot.has_value() && controller->activateAccountCredential(f.client, "user-uuid", "user-uuid", *slot, "0007", ""),
        "Activate transport test PIN");

    HTTPv1_Base::Request http;
    JWT::Token actor;
    actor.setSubject("user-uuid");
    actor.setClaim("app", "A");
    boost::json::value input = boost::json::object{{"slotId", *slot}, {"verification", "9999"},
        {"details", boost::json::object{{"operation", "changeCredential"}}}};
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    request.inputJSON = &input;
    request.jwtSigner = f.jwt;
    request.jwtValidator = f.jwt;

    // Transport rejection must not issue challenge cookies, delete credentials or count guesses.
    auto challenge = UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client);
    require(challenge.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST && challenge.cookiesMap.empty() &&
        DataFormat::JSON::ASSTRING(*challenge.responseJSON(), "error", "") == "https_required",
        "Current PIN verification requires HTTPS");
    auto deletion = UserPortal_Endpoints::removeCredential(nullptr, request, f.client);
    require(deletion.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST &&
        DataFormat::JSON::ASSTRING(*deletion.responseJSON(), "error", "") == "https_required" &&
        controller->doesCredentialSlotExistOnAccount("user-uuid", *slot), "HTTP cannot remove a PIN credential");
    require(controller->getAccountCredentialPublicData("user-uuid", *slot).badAttempts == 0,
        "HTTP PIN requests do not alter failure counters");

    http.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    input.as_object()["verification"] = "0007";
    challenge = UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client);
    require(!challenge.hasError() && challenge.cookiesMap.count("ChallengeToken") == 1,
        "HTTPS current PIN verification issues a challenge");
    require(!UserPortal_Endpoints::removeCredential(nullptr, request, f.client).hasError() &&
        !controller->doesCredentialSlotExistOnAccount("user-uuid", *slot), "HTTPS can remove a verified PIN credential");
    require(controller->removeAuthenticationSlot(f.client, "user-uuid", *slot), "Remove transport test slot");
}

/** @brief Exercise PIN records through real SQLite credentials, policy checks and concurrent operations. */
static void testPIN(Fixture &f)
{
    const std::string path = "/tmp/ufastauthd3-pin-test-" + Core::Helpers::Random::createUUIDv4();
    {
        std::ofstream file(path, std::ios::binary);
        file << std::string(32, 'K');
    }
    chmod(path.c_str(), 0600);
    boost::property_tree::ptree config;
    config.put("keys.v1", path);
    config.put("keys.v2", path);
    config.put("activeKeyId", "v1");
    config.put("memoryKiB", 19456);
    config.put("iterations", 2);
    PinCrypto::configure(config);
    require(PinCrypto::valid("0007") && PinCrypto::valid("000000007", 4, 12) && !PinCrypto::valid("123") && !PinCrypto::valid("12a4"), "PIN digit and length validation");
    const auto record = PinCrypto::create("user-uuid", "0007");
    require(!record.empty() && record != PinCrypto::create("user-uuid", "0007"), "Independent PIN salts");
    bool needsRehash = false;
    // Independent Python HMAC + reference libargon2 vector checks byte framing and binary KDF input.
    const std::string reference = R"({"v":1,"key":"v1","m":19456,"t":2,"p":1,"salt":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","hash":"5703ffd4c355ec86e868d532b12791d47027af514bfad953532ab4826c526d04"})";
    require(PinCrypto::verify("user-uuid", "0007", reference, needsRehash), "Reference HMAC/Argon2id construction vector");
    require(PinCrypto::verify("user-uuid", "0007", record, needsRehash) && !needsRehash, "Leading-zero PIN verification");
    require(!PinCrypto::verify("other-uuid", "0007", record, needsRehash) && !PinCrypto::verify("user-uuid", "0008", record, needsRehash), "UUID and PIN binding");
    for (const auto malformed : {"{}", "null", "{\"v\":true}", "{\"v\":999999999999999999999999}"})
    {
        require(!PinCrypto::verify("user-uuid", "0007", malformed, needsRehash), "Malformed PIN record rejected");
    }
    config.put("activeKeyId", "v2");
    PinCrypto::configure(config);
    require(PinCrypto::verify("user-uuid", "0007", record, needsRehash) && needsRehash, "Old key retained during rotation");
    config.put("keys.v1", "/missing/pin-secret");
    PinCrypto::configure(config);
    require(!PinCrypto::verify("user-uuid", "0007", record, needsRehash), "Unavailable historical key fails closed");
    config.put("keys.v1", path);
    config.put("activeKeyId", "v1");
    PinCrypto::configure(config);
    chmod(path.c_str(), 0644);
    require(PinCrypto::create("user-uuid", "0007").empty(), "Unprotected pepper rejected");
    chmod(path.c_str(), 0600);
    {
        std::ofstream file(path, std::ios::binary);
        file << std::string(32, 'X');
    }
    require(!PinCrypto::verify("user-uuid", "0007", record, needsRehash), "Incorrect pepper rejected");
    {
        std::ofstream file(path, std::ios::binary);
        file << std::string(32, 'K');
    }
    f.exec("INSERT INTO iam.authenticationSlots(slotId,description,function,strengthJSONValidator) VALUES(61,'PIN',6,'{}')");
    auto *controller = f.identity->authController;
    const auto credential = controller->createNewCredential(61, "0007", false);
    require(credential.hash.empty() && !credential.pendingPIN.empty(), "PIN creation defers hashing until UUID is known");
    require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", credential, 61), "Assign PIN");
    testPINTransport(f);
    // PIN is a repeatable slot type, with ordinary independent slot lifecycle settings.
    const auto secondPINSlot = controller->createAuthenticationSlot(f.client, "user-uuid",
        AuthenticationSlotDetails("Second PIN", HashFunction::PIN, boost::json::object{}, 3600, 0, false));
    require(secondPINSlot.has_value() && *secondPINSlot != 61, "Create another slot of the same PIN type");
    const auto secondCredential = controller->createNewCredential(*secondPINSlot, "0082", false);
    require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", secondCredential, *secondPINSlot),
        "Store a second PIN using existing credential management");
    // PIN slot validation contains only length bounds, independently of password strength rules.
    PinCrypto::configure(config);
    AuthenticationSlotDetails rangedPIN("PIN 6 to 8", HashFunction::PIN,
        boost::json::object{{"minLength", 6}, {"maxLength", 8}, {"enabled", true}, {"requireUppercase", true},
            {"requireSpecial", true}, {"disallowSequential", true}}, 0, 0, false);
    const auto rangedSlot = controller->createAuthenticationSlot(f.client, "user-uuid", rangedPIN);
    require(rangedSlot.has_value(), "Create a PIN slot with a 6 to 8 digit range");
    auto storedPINSettings = controller->listAllAuthenticationSlots().at(*rangedSlot);
    require(storedPINSettings.strengthJSONValidator.as_object().size() == 2 &&
        storedPINSettings.pinMinimumLength() == 6 && storedPINSettings.pinMaximumLength() == 8,
        "PIN slots persist only minimum and maximum length");
    for (const auto pin : {"000007", "0000007", "00000007"})
    {
        const auto validCredential = controller->createNewCredential(*rangedSlot, pin, false);
        require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", validCredential, *rangedSlot) &&
            controller->authenticateCredential(f.client, "user-uuid", pin, *rangedSlot) == AuthenticationResult::AUTHENTICATED,
            "PIN length range overrides defaults without password complexity validation");
    }
    for (const auto pin : {"00007", "000000007", "Abcd12", "12345!"})
    {
        const auto invalidCredential = controller->createNewCredential(*rangedSlot, pin, false);
        require(!controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", invalidCredential, *rangedSlot),
            "Reject PINs outside the slot length range or containing nondigits");
    }
    rangedPIN.strengthJSONValidator = boost::json::object{{"minLength", 8}, {"maxLength", 6}};
    require(!controller->createAuthenticationSlot(f.client, "user-uuid", rangedPIN), "Reject inverted PIN limits");
    require(!controller->updateAuthenticationSlotDetails(f.client, "user-uuid", *rangedSlot, rangedPIN), "Reject invalid PIN limit updates");
    rangedPIN.strengthJSONValidator = boost::json::object{{"minLength", 7}, {"maxLength", 8}};
    require(controller->updateAuthenticationSlotDetails(f.client, "user-uuid", *rangedSlot, rangedPIN) &&
        controller->listAllAuthenticationSlots().at(*rangedSlot).pinMinimumLength() == 7,
        "Update the existing slot's PIN length limits");
    PinCrypto::configure(config);
    const auto secondPINData = controller->getAccountCredentialPublicData("user-uuid", *secondPINSlot);
    require(secondPINData.expirationTimestamp >= time(nullptr) + 3595 &&
        controller->getAccountCredentialPublicData("user-uuid", 61).expirationTimestamp == 0,
        "Each PIN credential inherits its own slot expiration");
    require(controller->authenticateCredential(f.client, "user-uuid", "0082", *secondPINSlot) == AuthenticationResult::AUTHENTICATED,
        "One account authenticates a second PIN credential");
    require(f.identity->initializeDatabase(), "Idempotent legacy schema migration with PIN records");
    require(controller->authenticateCredential(f.client, "user-uuid", "0007", 61) == AuthenticationResult::AUTHENTICATED, "Authenticate assigned PIN");
    // The regular login continuation must still demand every required factor.
    f.exec("INSERT INTO iam.authenticationSchemeUsedSlots(f_schemeId,f_slotId,orderPriority,optional) VALUES(1,61,1,0)");
    boost::json::value embeddedInput = boost::json::object{
        {"accountName", "alice"}, {"app", "A"}, {"schemeId", 1},
        {"credentials", boost::json::array{boost::json::object{{"slotId", 1}, {"value", "incorrect"}},
            boost::json::object{{"slotId", 61}, {"value", "0007"}}}}};
    require(f.call(Method::_POST, "embedToken", embeddedInput).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST &&
        controller->getAccountCredentialPublicData("user-uuid", 1).badAttempts == 0,
        "Embedded PIN authentication rejects HTTP before verifying earlier factors");
    embeddedInput.as_object().at("credentials").as_array().front().as_object()["value"] = "secret";
    require(!f.call(Method::_POST, "embedToken", embeddedInput, "", "127.0.0.1").hasError(),
        "Embedded PIN authentication succeeds over HTTPS");
    auto firstFactor = f.authorize();
    require(!firstFactor.hasError() && !Fixture::hasLoginCookie(firstFactor), "Password cannot skip required PIN");
    const boost::json::object pinInput{{"accountName", "alice"}, {"app", "A"}, {"schemeId", 1}, {"currentSlotId", 61}, {"password", "0007"}};
    auto insecurePIN = f.call(Method::_POST, "authorize", pinInput, Fixture::transient(firstFactor));
    require(insecurePIN.hasError(), "PIN authentication rejects HTTP");
    auto secondFactor = f.call(Method::_POST, "authorize", pinInput, Fixture::transient(firstFactor), "127.0.0.1");
    require(!secondFactor.hasError() && Fixture::hasLoginCookie(secondFactor), "PIN completes existing MFA policy");
    f.exec("DELETE FROM iam.authenticationSchemeUsedSlots WHERE f_schemeId=1 AND f_slotId=61");
    require(controller->authenticateCredential(f.client, "user-uuid", "0008", 61) == AuthenticationResult::AUTHENTICATION_FAILED, "Incorrect PIN");
    require(controller->getAccountCredentialPublicData("user-uuid", 61).badAttempts == 1, "Existing PIN failure counter");
    require(controller->setAccountCredentialLockedStatus(f.client, "user-uuid", "user-uuid", 61, true), "Lock PIN");
    require(controller->authenticateCredential(f.client, "user-uuid", "0007", 61) == AuthenticationResult::LOCKED_CREDENTIAL, "Respect indefinite credential lock");
    require(controller->authenticateCredential(f.client, "user-uuid", "0082", *secondPINSlot) == AuthenticationResult::AUTHENTICATED &&
        controller->getAccountCredentialPublicData("user-uuid", *secondPINSlot).badAttempts == 0,
        "Locking or failing one PIN credential does not change another slot");
    require(controller->setAccountCredentialLockedStatus(f.client, "user-uuid", "user-uuid", 61, false), "Unlock PIN");
    config.put("activeKeyId", "v2");
    PinCrypto::configure(config);
    std::string rotatedBinding;
    require(controller->authenticateCredentialForChallenge(f.client, "user-uuid", "0007", 61, rotatedBinding) == AuthenticationResult::AUTHENTICATED &&
        controller->getAccountCredentialBinding("user-uuid", 61) == rotatedBinding, "Challenge proof binds the rotated PIN record");
    require(controller->authenticateCredential(f.client, "user-uuid", "0082", *secondPINSlot) == AuthenticationResult::AUTHENTICATED &&
        controller->getAccountCredentialPublicData("user-uuid", *secondPINSlot).expirationTimestamp == secondPINData.expirationTimestamp,
        "Each PIN slot rotates independently without changing expiration");
    config.put("keys.v1", "/missing/retired-secret");
    PinCrypto::configure(config);
    require(controller->authenticateCredential(f.client, "user-uuid", "0007", 61) == AuthenticationResult::AUTHENTICATED, "Rotated record no longer requires retired key");
    std::atomic<unsigned> successes{0};
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < 4; ++i)
    {
        threads.emplace_back([&] {
            if (controller->authenticateCredential(f.client, "user-uuid", "0007", 61) == AuthenticationResult::AUTHENTICATED)
            {
                ++successes;
            }
        });
    }
    for (auto &thread : threads)
    {
        thread.join();
    }
    require(successes == 4, "Concurrent PIN authentication");
    const auto replacement = controller->createNewCredential(61, "0029", true);
    std::thread attempt([&] { controller->authenticateCredential(f.client, "user-uuid", "0007", 61); });
    require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", replacement, 61), "Concurrent PIN replacement");
    attempt.join();
    require(controller->authenticateCredential(f.client, "user-uuid", "0007", 61) == AuthenticationResult::AUTHENTICATION_FAILED, "Replacement cannot be overwritten by authentication");
    require(controller->authenticateCredential(f.client, "user-uuid", "0029", 61) == AuthenticationResult::MUST_CHANGE_CREDENTIAL, "PIN reset requirement preserved");
    require(controller->authenticateCredential(f.client, "user-uuid", "0029", 61, Mode::CHALLENGE) == AuthenticationResult::AUTHENTICATION_FAILED, "Reject password challenge mode for PIN");
    const auto publicCredential = controller->getAccountCredentialPublicData("user-uuid", 61);
    require(publicCredential.hash.empty() && publicCredential.pendingPIN.empty(), "No PIN record in public data");
    require(controller->removeAccountCredential(f.client, "user-uuid", "user-uuid", 61), "Revoke PIN");
    require(!controller->doesCredentialSlotExistOnAccount("user-uuid", 61), "Revoked PIN removed");
    require(controller->authenticateCredential(f.client, "user-uuid", "0082", *secondPINSlot) == AuthenticationResult::AUTHENTICATED &&
        controller->getAccountCredentialPublicData("user-uuid", *secondPINSlot).expirationTimestamp == secondPINData.expirationTimestamp,
        "Replacing and revoking one PIN leaves the other credential unchanged");
    auto expiredPIN = controller->createNewCredential(*secondPINSlot, "0082", false);
    expiredPIN.expirationTimestamp = time(nullptr) - 10;
    require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", expiredPIN, *secondPINSlot) &&
        controller->authenticateCredential(f.client, "user-uuid", "0082", *secondPINSlot) == AuthenticationResult::EXPIRED_CREDENTIAL,
        "PIN expiry uses the existing credential mechanism");

    require(!controller->activateAccountCredential(f.client, "user-uuid", "user-uuid", 61, record, ""), "Cannot import a prehashed PIN as plaintext");
    require(controller->activateAccountCredential(f.client, "user-uuid", "user-uuid", 61, "0029", ""), "Activate PIN through existing credential API");
    Mantids30::Core::Memory::Abstract::UINT32 leaks;
    require(f.sql.qSelectSingleRow("SELECT COUNT(*) FROM logs.securityEvents_accountCredentials WHERE "
        "instr(eventDescription,'0007') > 0 OR instr(eventDescription,'0029') > 0 OR instr(eventDescription,'KKKKKKKK') > 0;", {}, {&leaks}) &&
        leaks.getValue() == 0, "Credential audit logs omit PINs and peppers");
    // Existing account disabling requires another administrator to remain available.
    f.exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) "
           "VALUES('pin-test-admin','9999-12-31 23:59:59',1,1,0,1)");
    // Exhaust the existing policy counter; PIN adds no separate retry state.
    const auto maxTries = controller->getGlobalAuthenticationPolicy().maxTries;
    for (unsigned i = 0; i < maxTries; ++i)
    {
        controller->authenticateCredential(f.client, "user-uuid", "9999", 61);
    }
    require(!f.identity->accounts->getAccountFlags("user-uuid").enabled || f.identity->accounts->getAccountFlags("user-uuid").blocked,
        "Existing account lockout applies to PIN");
    f.exec("UPDATE iam.accounts SET isEnabled=1,isBlocked=0 WHERE accountUUID='user-uuid'");
    require(controller->setAccountCredentialLockedStatus(f.client, "user-uuid", "user-uuid", 61, false), "Clear existing PIN failures");
    std::filesystem::remove(path);
    require(!IS_CREDENTIAL_AUTHENTICATED(controller->authenticateCredential(f.client, "user-uuid", "0029", 61)), "Unavailable active key fails closed");
    PinCrypto::configure({});
}

/** @brief Exercise one-use alternate verifiers through normal authentication and transactional failure paths. */
static void testDuressCredentials(Fixture &f)
{
    auto *controller = f.identity->authController;
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", 9999, "emergency"), "Empty slots cannot hold emergency protection");
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", 1, "secret"), "Normal and emergency passwords must differ");
    require(controller->setAccountDuressCredential(f.client, "user-uuid", 1, "emergency"), "Set emergency password");
    require(controller->hasAccountDuressCredential("user-uuid", 1) == true &&
        controller->hasAccountDuressCredential("user-uuid", 2) == false, "Emergency settings belong to one slot");
    require(f.identity->initializeDatabase() && controller->hasAccountDuressCredential("user-uuid", 1) == true,
        "Schema initialization preserves emergency protection");
    require(controller->authenticateCredential(f.client, "user-uuid", "secret", 1) == AuthenticationResult::AUTHENTICATED &&
        controller->hasAccountDuressCredential("user-uuid", 1) == true, "Normal authentication preserves its emergency verifier");

    // User responses expose the setting, while verifier material stays out of public credentials.
    JWT::Token actor;
    actor.setSubject("user-uuid");
    actor.setClaim("app", "A");
    RequestContext request;
    request.jwtToken = &actor;
    auto listing = UserPortal_Endpoints::listAllAuthCredentialSlotsPublicData(nullptr, request, f.client);
    require(!listing.hasError() && listing.responseJSON()->as_array().front().as_object().at("hasDuressCredential").as_bool(),
        "User credentials report emergency protection");
    require(controller->getAccountCredentialPublicData("user-uuid", 1).hash.empty(), "Public credentials omit alternate verifier material");

    // A failed transaction must preserve both the account and its one-use verifier.
    f.exec("CREATE TRIGGER iam.fail_emergency_disable BEFORE UPDATE OF isEnabled ON accounts "
           "WHEN NEW.accountUUID='user-uuid' AND NEW.isEnabled=0 BEGIN SELECT RAISE(ABORT,'test disable failure'); END;");
    require(controller->authenticateCredential(f.client, "user-uuid", "emergency", 1) == AuthenticationResult::INTERNAL_ERROR &&
        f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", 1) == true,
        "Failed emergency disable rolls back verifier consumption");
    f.exec("DROP TRIGGER iam.fail_emergency_disable");

    // The emergency check precedes all normal credential expiry and lock checks.
    f.exec("UPDATE iam.accountCredentials SET isLocked=1,mustChange=1,expiration='2000-01-01 00:00:00',badAttempts=2 "
           "WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=1");
    require(controller->authenticateCredential(f.client, "user-uuid", "emergency", 1) == AuthenticationResult::AUTHENTICATION_FAILED,
        "Emergency use returns the ordinary authentication failure");
    require(!f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", 1) == false,
        "Emergency use atomically disables the account and consumes the verifier");
    require(controller->getAccountCredentialPublicData("user-uuid", 1).badAttempts == 2,
        "Emergency use leaves normal credential counters untouched");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    f.setCredential(1, false);
    require(controller->authenticateCredential(f.client, "user-uuid", "emergency", 1) == AuthenticationResult::AUTHENTICATION_FAILED &&
        f.identity->accounts->getAccountFlags("user-uuid").enabled, "Consumed emergency passwords cannot disable the account again");

    // Replacing or deleting the parent credential clears its attached emergency verifier.
    require(controller->setAccountDuressCredential(f.client, "user-uuid", 2, "emergency-two"), "Set second-slot emergency password");
    f.setCredential(2, false);
    require(controller->hasAccountDuressCredential("user-uuid", 2) == false, "Credential replacement clears attached emergency protection");
    require(controller->setAccountDuressCredential(f.client, "user-uuid", 2, "emergency-two") &&
        controller->removeAccountCredential(f.client, "user-uuid", "user-uuid", 2) &&
        controller->hasAccountDuressCredential("user-uuid", 2) == false, "Credential removal cascades to emergency protection");
    f.setCredential(2, false);

    // Salted challenge mode uses the established slot salt for both verifiers.
    for (const auto function : {HashFunction::PLAIN, HashFunction::SHA256, HashFunction::SHA512, HashFunction::SSHA256, HashFunction::SSHA512})
    {
        const auto slot = controller->createAuthenticationSlot(f.client, "user-uuid",
            AuthenticationSlotDetails("Emergency challenge", function, boost::json::object{}, 0, 0, false));
        require(slot.has_value(), "Create emergency challenge slot");
        const auto normal = controller->createNewCredential(*slot, "normal-secret", false);
        require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", normal, *slot) &&
            controller->setAccountDuressCredential(f.client, "user-uuid", *slot, "alternate-secret"), "Store emergency challenge verifier");
        Mantids30::Core::Memory::Abstract::STRING hash;
        require(f.sql.qSelectSingleRow("SELECT hash FROM iam.accountDuressCredentials WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=:slot;",
            {{":slot", MAKE_VAR(UINT32, *slot)}}, {&hash}), "Read test alternate challenge verifier");
        const std::string challengeSalt = "test-challenge";
        require(controller->authenticateCredential(f.client, "user-uuid", Core::Helpers::Crypto::calcSHA256(hash.getValue() + challengeSalt),
            *slot, Mode::CHALLENGE, challengeSalt) == AuthenticationResult::AUTHENTICATION_FAILED &&
            !f.identity->accounts->getAccountFlags("user-uuid").enabled, "Every password function supports emergency challenge authentication");
        f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    }

    // The last administrator's explicitly configured emergency credential must still work.
    f.exec("UPDATE iam.accounts SET isAdmin=1 WHERE accountUUID='user-uuid'");
    require(controller->setAccountDuressCredential(f.client, "user-uuid", 1, "last-admin-emergency"), "Configure last administrator emergency protection");
    std::thread first([&] { controller->authenticateCredential(f.client, "user-uuid", "last-admin-emergency", 1); });
    std::thread second([&] { controller->authenticateCredential(f.client, "user-uuid", "last-admin-emergency", 1); });
    first.join();
    second.join();
    require(!f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", 1) == false,
        "Concurrent emergency use disables even the last administrator exactly once");
    f.exec("UPDATE iam.accounts SET isEnabled=1,isAdmin=0 WHERE accountUUID='user-uuid'");

    // TOTP uses an independent second seed; ordinary tokens retain their normal replay behavior.
    const std::string normalSeed = "JBSWY3DPEHPK3PXP", emergencySeed = "GEZDGNBVGY3TQOJQ";
    const auto otpSlot = controller->createAuthenticationSlot(f.client, "user-uuid",
        AuthenticationSlotDetails("Emergency TOTP", HashFunction::GAUTHTIME, boost::json::object{}, 0, 0, false));
    require(otpSlot.has_value() && controller->changeAccountCredential(f.client, "user-uuid", "user-uuid",
        controller->createNewCredential(*otpSlot, normalSeed, false), *otpSlot), "Create normal authenticator");
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", *otpSlot, normalSeed) &&
        !controller->setAccountDuressCredential(f.client, "user-uuid", *otpSlot, "invalid-seed"), "Reject identical or malformed emergency seeds");
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", *otpSlot, normalSeed + "A") &&
        !controller->setAccountDuressCredential(f.client, "user-uuid", *otpSlot, normalSeed + "AAAAAAAA"),
        "Reject alternate Base32 encodings and zero-extended keys that produce the normal authenticator's codes");
    require(controller->setAccountDuressCredential(f.client, "user-uuid", *otpSlot, emergencySeed), "Store second emergency authenticator");
    const auto normalCode = Core::Helpers::OTP::TOTP::generateTOTP(normalSeed);
    require(controller->authenticateCredential(f.client, "user-uuid", normalCode, *otpSlot) == AuthenticationResult::AUTHENTICATED &&
        controller->authenticateCredential(f.client, "user-uuid", normalCode, *otpSlot) == AuthenticationResult::AUTHENTICATION_FAILED,
        "Emergency checks do not consume normal OTPs or bypass replay detection");
    const auto emergencyCode = Core::Helpers::OTP::TOTP::generateTOTP(emergencySeed);
    f.exec("CREATE TRIGGER iam.fail_emergency_otp BEFORE UPDATE OF isEnabled ON accounts "
           "WHEN NEW.accountUUID='user-uuid' AND NEW.isEnabled=0 BEGIN SELECT RAISE(ABORT,'test OTP disable failure'); END;");
    require(controller->authenticateCredential(f.client, "user-uuid", emergencyCode, *otpSlot) == AuthenticationResult::INTERNAL_ERROR &&
        controller->hasAccountDuressCredential("user-uuid", *otpSlot) == true, "Failed emergency TOTP transaction preserves its seed");
    f.exec("DROP TRIGGER iam.fail_emergency_otp");
    require(controller->authenticateCredential(f.client, "user-uuid", emergencyCode, *otpSlot) == AuthenticationResult::AUTHENTICATION_FAILED &&
        !f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", *otpSlot) == false,
        "Second authenticator disables the account and deletes its seed");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");

    // PINs reuse their existing protected, UUID-bound records and slot length rules.
    const auto keyPath = "/tmp/ufastauthd3-duress-pin-" + Core::Helpers::Random::createUUIDv4();
    boost::property_tree::ptree config;
    config.put("activeKeyId", "emergency");
    config.put("keys.emergency", keyPath);
    config.put("memoryKiB", 19456);
    config.put("iterations", 2);
    PinCrypto::configure(config);
    require(PinCrypto::ensureActiveKey(), "Initialize emergency PIN key");
    const auto pinSlot = controller->createAuthenticationSlot(f.client, "user-uuid",
        AuthenticationSlotDetails("Emergency PIN", HashFunction::PIN, boost::json::object{{"minLength", 6}, {"maxLength", 8}}, 0, 0, false));
    require(pinSlot.has_value() && controller->changeAccountCredential(f.client, "user-uuid", "user-uuid",
        controller->createNewCredential(*pinSlot, "000007", false), *pinSlot), "Create normal PIN for emergency protection");
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", *pinSlot, "0007") &&
        !controller->setAccountDuressCredential(f.client, "user-uuid", *pinSlot, "000007"), "Emergency PINs obey slot bounds and differ from the normal PIN");
    require(controller->setAccountDuressCredential(f.client, "user-uuid", *pinSlot, "000008") &&
        controller->authenticateCredential(f.client, "user-uuid", "000007", *pinSlot) == AuthenticationResult::AUTHENTICATED,
        "Normal PIN still works with emergency protection configured");
    f.exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) VALUES('other-user','9999-12-31 23:59:59',0,1,0,1)");
    require(controller->changeAccountCredential(f.client, "other-user", "other-user",
        controller->createNewCredential(*pinSlot, "000009", false), *pinSlot) &&
        controller->setAccountDuressCredential(f.client, "other-user", *pinSlot, "000010"), "Another account has independent emergency protection");
    require(controller->authenticateCredential(f.client, "user-uuid", "000008", *pinSlot) == AuthenticationResult::AUTHENTICATION_FAILED &&
        !f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", *pinSlot) == false &&
        f.identity->accounts->getAccountFlags("other-user").enabled && controller->hasAccountDuressCredential("other-user", *pinSlot) == true,
        "Emergency PIN disables only its own account and consumes only its own verifier");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    std::filesystem::remove(keyPath);
    PinCrypto::configure({});
}

/** @brief Prove that a late credential replacement cannot authorize changes to its successor. */
static void testDuressProofLifetime(Fixture &f)
{
    auto *controller = f.identity->authController;
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    f.setCredential(1, false);
    const auto originalBinding = *controller->getAccountCredentialBinding("user-uuid", 1);

    /** @brief Deterministically replace a row after its successful verification, before authentication returns. */
    class SnapshotController : public IdentityManager_DB::AuthController_DB
    {
    public:
        /** @brief Share the existing fixture database and replace only once. */
        explicit SnapshotController(Fixture &fixture) : AuthController_DB(fixture.identity), fixture(fixture) {}
        /** @brief Simulate an interleaved reset after the verified snapshot has already been accepted. */
        void resetBadAttemptsOnAccountCredential(std::string_view uuid, const uint32_t &slot) override
        {
            AuthController_DB::resetBadAttemptsOnAccountCredential(uuid, slot);
            if (replace)
            {
                replace = false;
                const auto next = fixture.identity->authController->createNewCredential(slot, "reset-secret", false);
                require(fixture.identity->authController->changeAccountCredential(fixture.client, uuid, uuid, next, slot), "Interleave credential reset");
            }
        }
        Fixture &fixture;
        bool replace = true;
    };
    // Retain collectors alongside this fixture's other process-lifetime services.
    auto *snapshotController = new SnapshotController(f);
    std::string proofBinding;
    require(snapshotController->authenticateCredentialForChallenge(f.client, "user-uuid", "secret", 1, proofBinding) == AuthenticationResult::AUTHENTICATED &&
        proofBinding == originalBinding && controller->getAccountCredentialBinding("user-uuid", 1) != proofBinding,
        "Challenge proof identifies the verified snapshot rather than an interleaved replacement");
    require(!controller->setAccountDuressCredential(f.client, "user-uuid", 1, "old-proof-emergency", proofBinding),
        "Stale proof is rejected inside emergency credential mutation");
    const auto currentBinding = *controller->getAccountCredentialBinding("user-uuid", 1);
    require(controller->setAccountDuressCredential(f.client, "user-uuid", 1, "current-emergency", currentBinding) &&
        !controller->removeAccountDuressCredential(f.client, "user-uuid", 1, proofBinding) &&
        controller->hasAccountDuressCredential("user-uuid", 1) == true,
        "Stale proof cannot remove a successor credential's emergency protection");
    const auto replacement = controller->createNewCredential(1, "replacement-secret", false);
    require(!controller->changeAccountAuthenticatedCredential(f.client, "user-uuid", "user-uuid", 1, "current-emergency", replacement) &&
        !f.identity->accounts->getAccountFlags("user-uuid").enabled && controller->hasAccountDuressCredential("user-uuid", 1) == false,
        "Authenticated replacement handles emergency input without recursive database locking");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    require(controller->changeAccountAuthenticatedCredential(f.client, "user-uuid", "user-uuid", 1, "reset-secret", replacement) &&
        controller->authenticateCredential(f.client, "user-uuid", "replacement-secret", 1) == AuthenticationResult::AUTHENTICATED,
        "Normal authenticated credential replacement completes without database lock recursion");
    f.setCredential(1, false);
}

/** @brief Bind emergency configuration to recent verification of this account and slot over HTTPS. */
static void testDuressEndpoints(Fixture &f)
{
    HTTPv1_Base::Request http;
    http.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    JWT::Token actor;
    actor.setSubject("user-uuid");
    actor.setClaim("app", "A");
    actor.setJwtId("emergency-session");
    boost::json::value input = boost::json::object{{"slotId", 1}, {"secret", "endpoint-emergency"}};
    RequestContext request;
    request.clientRequest = &http;
    request.jwtToken = &actor;
    request.jwtSigner = f.jwt;
    request.jwtValidator = f.jwt;
    request.inputJSON = &input;
    require(UserPortal_Endpoints::setDuressCredential(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED,
        "Emergency configuration requires a signed current-credential challenge");
    boost::json::value verification = boost::json::object{{"slotId", 1}, {"verification", "secret"},
        {"details", boost::json::object{{"operation", "setDuressCredential"}}}};
    request.inputJSON = &verification;
    http.networkClientInfo.setClientInformation("127.0.0.1", false, "");
    require(UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
        "Emergency password verification also requires HTTPS");
    request.inputJSON = &input;
    http.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    JWT::Token proof;
    request.inputJSON = &verification;
    const auto issued = UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client);
    require(!issued.hasError() && f.jwt->verify(issued.cookiesMap.at("ChallengeToken").value, &proof) &&
        DataFormat::JSON::ASSTRING_D(proof.getClaim("credentialBinding"), "") == *f.identity->authController->getAccountCredentialBinding("user-uuid", 1),
        "Current-credential proof includes the identity of the actual verified credential");
    request.inputJSON = &input;
    const auto invoke = [&](JWT::Token token, bool secure = true) {
        HTTPv1_Base::Request current;
        current.networkClientInfo.setClientInformation("127.0.0.1", secure, "");
        current.headers.add("Cookie", "ChallengeToken=" + f.jwt->signFromToken(token, false));
        request.clientRequest = &current;
        return UserPortal_Endpoints::setDuressCredential(nullptr, request, f.client);
    };
    require(invoke(proof, false).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST, "HTTP cannot configure emergency protection");
    input.as_object()["slotId"] = 2;
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED &&
        f.identity->authController->hasAccountDuressCredential("user-uuid", 1) == false &&
        f.identity->authController->hasAccountDuressCredential("user-uuid", 2) == false,
        "A stale challenge cookie for another slot cannot configure the wrong credential");
    input.as_object().erase("slotId");
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "Emergency configuration requires an explicit intended slot");
    input.as_object()["slotId"] = 1;
    f.identity->authController->changeAccountCredential(f.client, "user-uuid", "user-uuid",
        f.identity->authController->createNewCredential(1, "changed-secret", false), 1);
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED,
        "A previous normal credential's proof cannot configure emergency protection");
    f.setCredential(1, false);
    proof.setExpirationTime(time(nullptr) - 1);
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "Expired proof cannot configure emergency protection");
    proof.setExpirationTime(time(nullptr) + 120);
    proof.setSubject("other-account");
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "Another account's challenge cannot configure emergency protection");
    proof.setSubject("user-uuid");
    proof.setClaim("parentTokenId", "other-session");
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "Another session's challenge cannot configure emergency protection");
    proof.setClaim("parentTokenId", "emergency-session");
    proof.setClaim("details", boost::json::object{{"operation", "changeCredential"}});
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED, "Normal replacement proof cannot configure emergency protection");
    proof.setClaim("details", boost::json::object{{"operation", "setDuressCredential"}});
    require(!invoke(proof).hasError() && f.identity->authController->hasAccountDuressCredential("user-uuid", 1) == true,
        "Verified user can configure emergency protection");
    http.headers.add("Cookie", "ChallengeToken=" + f.jwt->signFromToken(proof, false));
    request.clientRequest = &http;
    require(UserPortal_Endpoints::removeDuressCredential(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED,
        "Removal requires its own operation-scoped challenge");
    proof.setClaim("details", boost::json::object{{"operation", "removeDuressCredential"}});
    HTTPv1_Base::Request removal;
    removal.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    removal.headers.add("Cookie", "ChallengeToken=" + f.jwt->signFromToken(proof, false));
    request.clientRequest = &removal;
    require(!UserPortal_Endpoints::removeDuressCredential(nullptr, request, f.client).hasError() &&
        f.identity->authController->hasAccountDuressCredential("user-uuid", 1) == false, "Verified user can remove emergency protection");

    const auto slots = f.identity->authController->listAllAuthenticationSlots();
    const auto otpSlot = std::find_if(slots.begin(), slots.end(), [](const auto &slot) {
        return slot.second.passwordFunction == HashFunction::GAUTHTIME;
    });
    require(otpSlot != slots.end(), "Find the configured TOTP slot");
    proof.setClaim("slotId", otpSlot->first);
    proof.setClaim("credentialBinding", *f.identity->authController->getAccountCredentialBinding("user-uuid", otpSlot->first));
    proof.setClaim("details", boost::json::object{{"operation", "setDuressCredential"}});
    input = boost::json::object{{"slotId", otpSlot->first}, {"secret", "GEZDGNBVGY3TQOJQ"}, {"code", "invalid"}};
    require(invoke(proof).getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST &&
        f.identity->authController->hasAccountDuressCredential("user-uuid", otpSlot->first) == false,
        "The new emergency authenticator must be verified on the server");
    input.as_object()["code"] = Core::Helpers::OTP::TOTP::generateTOTP("GEZDGNBVGY3TQOJQ");
    require(!invoke(proof).hasError() && f.identity->authController->hasAccountDuressCredential("user-uuid", otpSlot->first) == true,
        "The server accepts a verified second authenticator");
    require(f.identity->authController->removeAccountDuressCredential(f.client, "user-uuid", otpSlot->first),
        "Remove test emergency authenticator");

    // Both interactive and embedded authentication use the same silent emergency failure.
    require(f.identity->authController->setAccountDuressCredential(f.client, "user-uuid", 1, "login-emergency"), "Set interactive emergency password");
    auto login = f.call(Method::_POST, "authorize", boost::json::object{{"accountName", "alice"}, {"app", "A"},
        {"schemeId", 1}, {"currentSlotId", 1}, {"password", "login-emergency"}});
    require(login.getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED && !Fixture::hasLoginCookie(login) &&
        DataFormat::JSON::ASSTRING(*login.responseJSON(), "error", "") == "AUTH_ERR_106" &&
        !f.identity->accounts->getAccountFlags("user-uuid").enabled, "Interactive emergency use returns ordinary failure and no login cookie");
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    require(f.identity->authController->setAccountDuressCredential(f.client, "user-uuid", 1, "embedded-emergency"), "Set embedded emergency password");
    auto embedded = f.call(Method::_POST, "embedToken", boost::json::object{{"accountName", "alice"}, {"app", "A"}, {"schemeId", 1},
        {"credentials", boost::json::array{boost::json::object{{"slotId", 1}, {"value", "embedded-emergency"}}}}});
    require(embedded.getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED &&
        !f.identity->accounts->getAccountFlags("user-uuid").enabled &&
        f.identity->authController->hasAccountDuressCredential("user-uuid", 1) == false, "Embedded emergency use also disables the account without issuing tokens");
}

/** @brief Normal replacement cannot bypass emergency protection with a stale or cross-slot challenge. */
static void testUserCredentialProofRoutes(Fixture &f)
{
    auto *controller = f.identity->authController;
    f.exec("UPDATE iam.accounts SET isEnabled=1 WHERE accountUUID='user-uuid'");
    f.setCredential(1, false);
    HTTPv1_Base::Request proofRequest;
    proofRequest.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    JWT::Token actor;
    actor.setSubject("user-uuid");
    actor.setJwtId("normal-proof-session");
    actor.setClaim("app", "A");
    boost::json::value verification = boost::json::object{{"slotId", 1}, {"verification", "secret"},
        {"details", boost::json::object{{"operation", "changeCredential"}}}};
    RequestContext request;
    request.clientRequest = &proofRequest;
    request.jwtToken = &actor;
    request.jwtSigner = f.jwt;
    request.jwtValidator = f.jwt;
    request.inputJSON = &verification;
    auto issued = UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client);
    require(!issued.hasError(), "Verify current credential for normal replacement");
    const auto signedProof = issued.cookiesMap.at("ChallengeToken").value;
    const auto previousBinding = *controller->getAccountCredentialBinding("user-uuid", 1);
    const auto next = controller->createNewCredential(1, "replacement-proof-secret", false);
    boost::json::value input = boost::json::object{{"slotId", 2}, {"credential", next.toJSON(controller->getGlobalAuthenticationPolicy())}};
    HTTPv1_Base::Request replacementRequest;
    replacementRequest.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    replacementRequest.headers.add("Cookie", "ChallengeToken=" + signedProof);
    request.clientRequest = &replacementRequest;
    request.inputJSON = &input;
    require(UserPortal_Endpoints::changeCredential(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED &&
        controller->getAccountCredentialBinding("user-uuid", 1) == previousBinding,
        "A normal replacement request cannot use another slot's shared challenge cookie");

    require(controller->changeAccountCredential(f.client, "user-uuid", "user-uuid",
        controller->createNewCredential(1, "new-normal-secret", false), 1) &&
        controller->setAccountDuressCredential(f.client, "user-uuid", 1, "new-emergency-secret"), "Configure emergency protection after a normal reset");
    const auto currentBinding = *controller->getAccountCredentialBinding("user-uuid", 1);
    input.as_object()["slotId"] = 1;
    require(UserPortal_Endpoints::changeCredential(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED &&
        controller->getAccountCredentialBinding("user-uuid", 1) == currentBinding &&
        controller->hasAccountDuressCredential("user-uuid", 1) == true,
        "An old normal-replacement proof cannot overwrite a reset credential or clear its emergency verifier");
    require(!controller->changeAccountCredential(f.client, "user-uuid", "user-uuid", next, 1, previousBinding) &&
        controller->hasAccountDuressCredential("user-uuid", 1) == true,
        "Normal replacement rechecks the expected verifier inside the credential mutation lock");

    verification.as_object()["verification"] = "new-normal-secret";
    request.clientRequest = &proofRequest;
    request.inputJSON = &verification;
    issued = UserPortal_Endpoints::createChallengeToken(nullptr, request, f.client);
    require(!issued.hasError(), "Verify the new normal credential");
    HTTPv1_Base::Request freshReplacement;
    freshReplacement.networkClientInfo.setClientInformation("127.0.0.1", true, "");
    freshReplacement.headers.add("Cookie", "ChallengeToken=" + issued.cookiesMap.at("ChallengeToken").value);
    request.clientRequest = &freshReplacement;
    request.inputJSON = &input;
    auto changed = UserPortal_Endpoints::changeCredential(nullptr, request, f.client);
    require(!changed.hasError() && changed.cookiesMap.count("ChallengeToken") == 1 &&
        controller->hasAccountDuressCredential("user-uuid", 1) == false &&
        controller->authenticateCredential(f.client, "user-uuid", "replacement-proof-secret", 1) == AuthenticationResult::AUTHENTICATED,
        "Freshly verified normal replacement still succeeds and cascades its attached emergency verifier");
    require(UserPortal_Endpoints::changeCredential(nullptr, request, f.client).getHTTPResponseCode() == Status::Code::S_401_UNAUTHORIZED,
        "The replaced verifier invalidates the old normal management proof");
}

/** @brief Run all regressions without opening sockets or accessing service databases. */
int main()
{
    try
    {
        // Keep the fixture and its background service dependencies alive until process exit.
        auto *fixture = new Fixture();
        testResourceHistory(*fixture);
        testAdminDashboard(*fixture);
        testAdminLogs(*fixture);
        testPortalInitialization(*fixture);
        testLoginIdentifierValidation(*fixture);
        testAccountsAndAuthentication(*fixture);
        testEmbeddedLogin(*fixture);
        testSessions(*fixture);
        testSessionHistory(*fixture);
        testLastLoginDetails(*fixture);
        testApplicationDirectory(*fixture);
        testApplicationBranding(*fixture);
        testAccountFieldDirectory(*fixture);
        testAccountImages(*fixture);
        testAccountFieldGroups(*fixture);
        testDefaultIAMIcons(*fixture);
        testAccountDeletion(*fixture);
        testApplicationURLVariables(*fixture);
        testGlobalSettings(*fixture);
        testAdminAccountRequiredFields(*fixture);
        testRegistrationPasswordPolicy();
        auto *registrationFixture = new Fixture();
        testRegistration(*registrationFixture);
        // Keep this independent legacy fixture alive for its background collectors as well.
        auto *legacyFixture = new Fixture(true);
        require(legacyFixture->identity->accounts->doesAccountExist("legacy-uuid") &&
            legacyFixture->identity->accounts->getAccountFlags("legacy-uuid").enabled, "Schema upgrade lost an existing account");
        auto *pinFixture = new Fixture();
        testPINKeyInitialization();
        testPIN(*pinFixture);
        auto *duressFixture = new Fixture();
        testDuressCredentials(*duressFixture);
        testDuressProofLifetime(*duressFixture);
        testDuressEndpoints(*duressFixture);
        testUserCredentialProofRoutes(*duressFixture);
        std::cout << "Security regression tests passed\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
