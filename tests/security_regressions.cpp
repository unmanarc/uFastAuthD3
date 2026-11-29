#include "IdentityManager/identitymanager_db.h"
#include "Web/LoginPortal/loginportal_endpoints.h"
#include "Web/SessionAuthHandler/websessionauthhandler_endpoints.h"
#include "Web/UserPortal/userportal_endpoints.h"
#include "Web/AppSync/appsync_endpoints.h"
#include "Web/AdminPortal/adminportal_endpoints_applications.h"
#include "Web/AdminPortal/adminportal_endpoints.h"
#include "globals.h"

#include <Mantids30/DB/SQLite3/sqlconnector_sqlite3.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <iostream>
#include <algorithm>
#include <stdexcept>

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

    /** @brief Create independent databases, a login alias, applications and a password factor. */
    Fixture()
    {
        Globals::appLog = std::make_shared<Runtime::Logs::AppLog>();
        jwt->setSharedSecret("regression-test-signing-key");
        require(sql.connectInMemory() && sql.attach(":memory:", "iam") && sql.attach(":memory:", "logs"), "Open databases");
        // Runtime collectors are process services; this single fixture lives until process exit.
        identity = new IdentityManager_DB(&sql);
        Globals::setIdentityManager(identity);
        require(identity->initializeDatabase(), "Initialize schema");
        exec("INSERT INTO iam.accounts(accountUUID,expiration,isAdmin,isEnabled,isBlocked,isAccountConfirmed) VALUES('user-uuid','9999-12-31 23:59:59',0,1,0,1)");
        exec("INSERT INTO iam.accountDetailFields(fieldName,fieldDescription,isLoginIdentifier,orderPriority) VALUES('USERNAME','Login',1,0)");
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
    APIReturn call(Method method, const std::string &name, boost::json::value input, const std::string &bearer = "")
    {
        HTTPv1_Base::Request http;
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
        return call(Method::POST, "authorize", boost::json::object{
            {"accountName", "alice"}, {"app", "A"}, {"schemeId", 1},
            {"currentSlotId", slot}, {"password", "secret"}}, bearer);
    }

    /** @brief Replace a factor using a signed intermediate login token. */
    APIReturn change(uint32_t slot, const std::string &bearer)
    {
        return call(Method::PUT, "changeCredential", boost::json::object{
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
    auto response = f.call(Method::POST, "embedToken", input);
    require(!response.hasError(), "Embedded login failed");
    JWT::Token access;
    require(f.jwt->verify(std::string(DataFormat::JSON::ASSTRING(*response.responseJSON(), "accessToken", "")), &access), "Embedded token already expired or invalid");
    require(access.getSubject() == "user-uuid", "Embedded token subject contains the login alias");

    f.setCredential(1, true);
    require(f.call(Method::POST, "embedToken", input).hasError(), "Embedded login bypassed mandatory reset");
    f.exec("UPDATE iam.authenticationSlots SET canSkipWhenExpired=1 WHERE slotId=1");
    f.exec("UPDATE iam.accountCredentials SET expiration='2000-01-01 00:00:00' WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=1");
    require(f.call(Method::POST, "embedToken", input).hasError(), "Skippable expiration bypassed explicit reset");
    f.exec("UPDATE iam.accountCredentials SET mustChange=0 WHERE f_accountUUID='user-uuid' AND f_AuthSlotId=1");
    require(!f.call(Method::POST, "embedToken", input).hasError(), "Explicitly skippable expiration rejected");
    f.exec("UPDATE iam.authenticationSlots SET canSkipWhenExpired=0 WHERE slotId=1");
    require(f.call(Method::POST, "embedToken", input).hasError(), "Embedded login bypassed non-skippable expiration");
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
    require(adminEndpoints->handleEndpoint(Method::PATCH, "updateApplicationBranding", adminRequest, {"APP_MODIFY"}, false, {}, &adminResponse)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Anonymous admin image write accepted");
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    require(adminEndpoints->handleEndpoint(Method::PATCH, "updateApplicationBranding", adminRequest, {}, false, authenticated, &adminResponse)
                == Endpoints::HandleResult::INVALID_SCOPE, "Image write accepted without APP_MODIFY");
    require(adminEndpoints->handleEndpoint(Method::PATCH, "updateApplicationBranding", adminRequest, {"APP_MODIFY"}, false, authenticated, &adminResponse)
                == Endpoints::HandleResult::SUCCESS && !adminResponse.hasError(), "Manual upload failed");
    auto info = ApplicationEndpoints::getApplicationInfo(nullptr, request, f.client);
    require(DataFormat::JSON::MEMBER_OR_NULL(*info.responseJSON(), "branding").as_object().at("logo").as_string() == png, "Editor cannot retrieve uploaded logo");
    auto publicRequest = request;
    APIReturn publicData;
    require(f.endpoints->handleEndpoint(Method::GET, "getApplicationLoginPublicData", publicRequest, {}, false, {}, &publicData) == Endpoints::HandleResult::SUCCESS, "Dispatch public branding");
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

/** @brief Preserve the browser's JSON login query and remaining session lifetime. */
static void testPortalInitialization(Fixture &f)
{
    auto login = f.call(Method::GET, "getApplicationLoginPublicData", boost::json::object{{"app", "A"}});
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
    require(endpoints->handleEndpoint(Method::GET, "getDashboard", request, scopes, false, {}, &response)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Dashboard allowed anonymous access");
    Server::WebRESTFul::Security::ReceivedAuth authenticated;
    authenticated.hasVerifiedJWTAccessTokenCookie = true;
    for (const auto &scope : scopes)
    {
        auto incomplete = scopes;
        incomplete.erase(scope);
        require(endpoints->handleEndpoint(Method::GET, "getDashboard", request, incomplete, false, authenticated, &response)
                    == Endpoints::HandleResult::INVALID_SCOPE, "Dashboard omitted required read scope: " + scope);
    }
    require(endpoints->handleEndpoint(Method::GET, "getDashboard", request, scopes, false, authenticated, &response)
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
    require(endpoints->handleEndpoint(Method::GET, "getResourceHistory", request, {"CONFIG_READ"}, false, {}, &response)
                == Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Resource history allowed anonymous access");
    require(endpoints->handleEndpoint(Method::GET, "getResourceHistory", request, {"ACCOUNT_READ", "AUTH_READ", "APP_READ"}, false, authenticated, &response)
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
        require(endpoints->handleEndpoint(Method::GET, "getResourceHistory", request, {"CONFIG_READ"}, false, authenticated, &response)
                    == Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized resource history failed");
        const auto &history = response.responseJSON()->as_object();
        require(history.at("resolution").as_string() == resolution && history.at("capacity").as_uint64() == 2,
                "Resource endpoint returned incorrect history metadata");
        require(history.at("running").as_bool() && history.at("samples").as_array().size() == 1,
                "Resource endpoint did not return the immediate sample");
        require(history.at("latest").as_object().at("processId").is_number(), "Resource endpoint omitted native process measurements");
        require(history.at("latest").as_object().at("processCpuPercent").is_null(), "First resource sample fabricated a CPU rate");
    }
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
        require(endpoints->handleEndpoint(Method::GET, endpoint, request, scopes, false, {}, &response) ==
                    Endpoints::HandleResult::AUTHENTICATION_REQUIRED, "Log endpoint allowed anonymous access");
        for (const auto &scope : scopes)
        {
            auto incomplete = scopes;
            incomplete.erase(scope);
            require(endpoints->handleEndpoint(Method::GET, endpoint, request, incomplete, false, authenticated, &response) ==
                        Endpoints::HandleResult::INVALID_SCOPE, "Log endpoint omitted a required read scope");
        }
        require(endpoints->handleEndpoint(Method::GET, endpoint, request, scopes, false, authenticated, &response) ==
                    Endpoints::HandleResult::SUCCESS && !response.hasError(), "Authorized log read failed");
        for (const boost::json::value invalid : {boost::json::value(nullptr), boost::json::value(boost::json::object{{"length", 101}}),
             boost::json::value(boost::json::object{{"length", -1}}), boost::json::value(boost::json::object{{"start", 1.5}}),
             boost::json::value(boost::json::object{{"sort", "occurredAt;DELETE"}}), boost::json::value(boost::json::object{{"direction", "sideways"}}),
             boost::json::value(boost::json::object{{"search", 42}}), boost::json::value(boost::json::object{{"status", "bogus"}}),
             boost::json::value(boost::json::object{{"from", 2}, {"to", 1}}), boost::json::value(boost::json::object{{"category", "bogus"}})})
        {
            input = invalid;
            require(endpoints->handleEndpoint(Method::GET, endpoint, request, scopes, false, authenticated, &response) ==
                        Endpoints::HandleResult::SUCCESS && response.getHTTPResponseCode() == Status::Code::S_400_BAD_REQUEST,
                    "Log endpoint accepted malformed filters");
        }
    }
    f.exec("ALTER TABLE logs.applicationAccess_accountSessions RENAME TO hidden_log_sessions");
    require(!f.identity->searchAdminLogs("history", boost::json::object{}), "Log search hid a storage failure");
    f.exec("ROLLBACK TO admin_logs_test");
    f.exec("RELEASE admin_logs_test");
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
        testAccountsAndAuthentication(*fixture);
        testEmbeddedLogin(*fixture);
        testSessions(*fixture);
        testSessionHistory(*fixture);
        testLastLoginDetails(*fixture);
        testApplicationBranding(*fixture);
        testAccountFieldDirectory(*fixture);
        std::cout << "Security regression tests passed\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
