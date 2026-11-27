#include "IdentityManager/identitymanager_db.h"
#include "Web/LoginPortal/loginportal_endpoints.h"
#include "Web/SessionAuthHandler/websessionauthhandler_endpoints.h"
#include "globals.h"

#include <Mantids30/DB/SQLite3/sqlconnector_sqlite3.h>
#include <Mantids30/Core/Memory/a_datetime.h>
#include <iostream>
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

/** @brief Run all regressions without opening sockets or accessing service databases. */
int main()
{
    try
    {
        // Keep the fixture and its background service dependencies alive until process exit.
        auto *fixture = new Fixture();
        testAccountsAndAuthentication(*fixture);
        testEmbeddedLogin(*fixture);
        testSessions(*fixture);
        std::cout << "Security regression tests passed\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
