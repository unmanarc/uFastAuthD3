#include "IdentityManager/identitymanager_db.h"
#include "Web/LoginPortal/loginportal_endpoints.h"
#include "Web/SessionAuthHandler/websessionauthhandler_endpoints.h"
#include "Web/AppSync/appsync_endpoints.h"
#include "Web/AdminPortal/adminportal_endpoints_applications.h"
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

/** @brief Run all regressions without opening sockets or accessing service databases. */
int main()
{
    try
    {
        // Keep the fixture and its background service dependencies alive until process exit.
        auto *fixture = new Fixture();
        testPortalInitialization(*fixture);
        testAccountsAndAuthentication(*fixture);
        testEmbeddedLogin(*fixture);
        testSessions(*fixture);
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
