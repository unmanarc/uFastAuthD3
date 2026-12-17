/** @file @brief Challenge-gated self-registration with bounded, single-use sessions. */
#include "loginportal_endpoints.h"
#include "registrationpolicy.h"
#include "globals.h"

#include <Mantids30/Core/Helpers/crypto.h>
#include <Mantids30/Core/Helpers/random.h>
#include <Mantids30/Core/Helpers/totp.h>
#include <boost/regex.hpp>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <mutex>

using namespace Mantids30;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul::RESTful;
using namespace Mantids30::DataFormat;

namespace RegistrationDetail
{
using Clock = std::chrono::steady_clock;
using ClientDetails = IdentityManager::ClientDetails;

/** @brief Retain only challenge metadata and request digests; never retain submitted passwords. */
struct Session
{
    std::string ip;
    std::string nonce;
    Clock::time_point created = Clock::now();
    Clock::time_point expires = created + std::chrono::seconds(120);
    Clock::time_point ready;
    std::string digest;
    unsigned attempts = 0;
    bool verified = false;
    bool busy = false;
};
static std::mutex mutex;
static std::map<std::string, Session> sessions; ///< Bounded process-local challenges and registration grants.
static std::map<std::string, std::pair<Clock::time_point, unsigned>> quotas; ///< Keep quotas after successful grants are consumed.
static constexpr unsigned difficulty = 5; ///< Five leading hexadecimal zeroes in SHA-256 (20 bits).

/** @brief Keep registration grants and account setup data out of HTTP caches. */
static APIReturn noStore(const boost::json::object &body)
{
    APIReturn response(body);
    response.addHeader("Cache-Control", "no-store");
    return response;
}

/** @brief Apply the registration switch to every public registration operation. */
static bool enabled()
{
    return Globals::pConfig.get<bool>("LoginPortal.Registration.AllowSelfRegistration", false);
}

/** @brief Remove expired entries before evaluating capacity and per-address quotas. */
static void purge()
{
    for (auto it = quotas.begin(); it != quotas.end();)
    {
        if (it->second.first <= Clock::now())
        {
            it = quotas.erase(it);
        }
        else
        {
            ++it;
        }
    }
    for (auto it = sessions.begin(); it != sessions.end();)
    {
        if (it->second.expires <= Clock::now() && !it->second.busy)
        {
            it = sessions.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

/** @brief Verify purpose, signature, expiry and the process-local, address-bound session. */
static std::string sessionId(const RequestContext &request, const ClientDetails &client, bool &expired)
{
    JWT::Token token;
    JWT::VerifyError errors = JWT::VerifyError::NONE;
    expired = false;
    const bool valid = request.jwtValidator && request.jwtValidator->verify(request.clientRequest->getAuthorizationBearer(), &token, &errors);
    if (token.getAudience() != "IAM_REGISTRATION" || token.getClaim("purpose") != "account_registration")
    {
        return {};
    }
    if (!valid || !token.isValid())
    {
        // Cached signature verification may omit claim errors; inspect only verified-path payloads.
        expired = (errors == JWT::VerifyError::EXPIRED || errors == JWT::VerifyError::NONE) &&
            token.hasClaim("exp") && time(nullptr) >= token.getExpirationTime() &&
            time(nullptr) >= token.getNotBefore() && !token.isRevoked();
        return {};
    }
    std::lock_guard<std::mutex> lock(mutex);
    purge();
    const std::string id(token.getJwtId());
    const auto it = sessions.find(id);
    if (it == sessions.end() || !it->second.verified || it->second.ip != client.ipAddress || it->second.attempts >= 10)
    {
        return {};
    }
    return id;
}

/** @brief Allow initial entry of required fields and optional fields explicitly editable by users. */
static bool availableField(const AccountDetailField &field)
{
    return !field.isOptionalField || field.canUserEdit() || field.isLoginIdentifier;
}

/** @brief Build server-owned memberships and required factors from default LOGIN schemes. */
static bool configuration(std::map<std::string, ApplicationDef> &apps, std::map<uint32_t, AuthenticationSlotDetails> &slots)
{
    auto *identity = Globals::getIdentityManager();
    apps[IAM_LOGINPORTAL_APPNAME] = {};
    apps[IAM_USRPORTAL_APPNAME] = {false, {"GENERIC_USER"}};
    for (const auto &app : identity->applications->listApplications())
    {
        const auto attributes = identity->applications->getApplicationAttributes(app);
        if (attributes && attributes->enrollOnRegistration)
        {
            auto &definition = apps[app];
            if (!attributes->defaultRegistrationRole.empty())
            {
                if (!identity->applicationRoles->doesRoleExist(app, attributes->defaultRegistrationRole))
                {
                    return false;
                }
                definition.roles.insert(attributes->defaultRegistrationRole);
            }
        }
    }
    bool portalScheme = false;
    for (const auto &[app, definition] : apps)
    {
        const auto scheme = identity->applicationActivities->getApplicationActivityDefaultScheme(app, "LOGIN");
        if (!scheme)
        {
            continue;
        }
        portalScheme = portalScheme || app == IAM_LOGINPORTAL_APPNAME || app == IAM_USRPORTAL_APPNAME;
        for (const auto &slot : identity->authController->listAuthenticationSlotsUsedByScheme(*scheme))
        {
            if (!slot.optional)
            {
                if (!slot.details.passwordFunction)
                {
                    return false;
                }
                slots[slot.slotId] = slot.details;
            }
        }
    }
    return portalScheme && !slots.empty();
}

/** @brief Release a completed attempt, retaining failed sessions for a bounded number of delayed retries. */
struct Attempt
{
    std::string id;
    bool success = false;
    /** @brief Consume a successful grant or release a failed attempt for a delayed retry. */
    ~Attempt()
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto it = sessions.find(id);
        if (it != sessions.end())
        {
            if (success)
            {
                sessions.erase(it);
            }
            else
            {
                it->second.busy = false;
                it->second.digest.clear();
                ++it->second.attempts;
            }
        }
    }
};
}

LoginPortal_Endpoints::APIReturn LoginPortal_Endpoints::getRegistrationChallenge(void *, const RequestContext &, ClientDetails &client)
{
    using namespace RegistrationDetail;
    if (!enabled())
    {
        return {Status::Code::S_403_FORBIDDEN, "registration_disabled", "User registration is disabled."};
    }
    std::lock_guard<std::mutex> lock(mutex);
    purge();
    const auto quota = quotas.find(client.ipAddress);
    if (sessions.size() >= 4096 || (quota == quotas.end() && quotas.size() >= 4096) ||
        (quota != quotas.end() && quota->second.second >= 6))
    {
        return {Status::Code::S_429_TOO_MANY_REQUESTS, "rate_limited", "Please wait a minute before starting another registration."};
    }
    if (quota == quotas.end())
    {
        quotas.emplace(client.ipAddress, std::make_pair(Clock::now() + std::chrono::minutes(1), 1));
    }
    else
    {
        ++quota->second.second;
    }
    const std::string id = Core::Helpers::Random::createUUIDv4();
    Session session;
    session.ip = client.ipAddress;
    session.nonce = *Core::Helpers::Random::createRandomString(48);
    sessions.emplace(id, session);
    return noStore({{"challengeId", id}, {"nonce", session.nonce}, {"difficulty", difficulty}, {"expiresIn", 120}});
}

LoginPortal_Endpoints::APIReturn LoginPortal_Endpoints::solveRegistrationChallenge(void *, const RequestContext &request, ClientDetails &client)
{
    using namespace RegistrationDetail;
    if (!enabled())
    {
        return {Status::Code::S_403_FORBIDDEN, "registration_disabled", "User registration is disabled."};
    }
    const std::string id(JSON::ASSTRING(*request.inputJSON, "challengeId", ""));
    const std::string solution(JSON::ASSTRING(*request.inputJSON, "solution", ""));
    std::lock_guard<std::mutex> lock(mutex);
    purge();
    const auto it = sessions.find(id);
    if (it == sessions.end() || it->second.verified || it->second.ip != client.ipAddress || solution.empty() || solution.size() > 32)
    {
        return {Status::Code::S_403_FORBIDDEN, "invalid_challenge", "Start a new registration challenge."};
    }
    if (++it->second.attempts > 10 || Core::Helpers::Crypto::calcSHA256(it->second.nonce + ":" + solution).compare(0, difficulty, std::string(difficulty, '0')) != 0)
    {
        if (it->second.attempts > 10)
        {
            sessions.erase(it);
        }
        return {Status::Code::S_403_FORBIDDEN, "invalid_solution", "The challenge solution is invalid."};
    }
    const auto lifetime = std::clamp(Globals::pConfig.get<int>("LoginPortal.Registration.SessionTimeoutSeconds", 300), 120, 900);
    JWT::Token token;
    token.setAudience("IAM_REGISTRATION");
    token.setClaim("purpose", "account_registration");
    token.setJwtId(id);
    token.setIssuedAt(time(nullptr));
    token.setNotBefore(time(nullptr));
    token.setExpirationTime(time(nullptr) + lifetime);
    const std::string signedToken = request.jwtSigner ? request.jwtSigner->signFromToken(token, false) : "";
    if (signedToken.empty())
    {
        return {Status::Code::S_500_INTERNAL_SERVER_ERROR, "signing_failed", "Registration is temporarily unavailable."};
    }
    it->second.verified = true;
    it->second.attempts = 0;
    it->second.nonce.clear();
    it->second.expires = Clock::now() + std::chrono::seconds(lifetime);
    return noStore({{"registrationToken", signedToken}, {"expiresIn", lifetime}});
}

LoginPortal_Endpoints::APIReturn LoginPortal_Endpoints::getRegistrationData(void *, const RequestContext &request, ClientDetails &client)
{
    using namespace RegistrationDetail;
    if (!enabled())
    {
        return {Status::Code::S_403_FORBIDDEN, "registration_disabled", "User registration is disabled."};
    }
    bool expired = false;
    if (sessionId(request, client, expired).empty())
    {
        return {Status::Code::S_403_FORBIDDEN, expired ? "registration_token_expired" : "invalid_session",
            expired ? "Registration token expired. Please start registration again." : "Complete the registration challenge again."};
    }
    std::map<std::string, ApplicationDef> apps;
    std::map<uint32_t, AuthenticationSlotDetails> slots;
    if (!configuration(apps, slots))
    {
        return {Status::Code::S_503_SERVICE_UNAVAILABLE, "registration_configuration", "Registration is not configured. Please contact an administrator."};
    }
    boost::json::array fieldsJSON, slotsJSON;
    for (const auto &[name, field] : Globals::getIdentityManager()->accounts->listAccountDetailFields())
    {
        if (availableField(field))
        {
            auto entry = field.toJSON();
            entry["name"] = name;
            fieldsJSON.push_back(entry);
        }
    }
    for (const auto &[id, details] : slots)
    {
        slotsJSON.push_back(boost::json::object{{"slotId", id}, {"details", details.toJSON()}});
    }
    return noStore({{"fields", fieldsJSON}, {"slots", slotsJSON}});
}

LoginPortal_Endpoints::APIReturn LoginPortal_Endpoints::registerAccount(void *, const RequestContext &request, ClientDetails &client)
{
    using namespace RegistrationDetail;
    if (!enabled())
    {
        return {Status::Code::S_403_FORBIDDEN, "registration_disabled", "User registration is disabled."};
    }
    bool expired = false;
    const std::string id = sessionId(request, client, expired);
    if (id.empty())
    {
        return {Status::Code::S_403_FORBIDDEN, expired ? "registration_token_expired" : "invalid_session",
            expired ? "Registration token expired. Please start registration again." : "Complete the registration challenge again."};
    }
    const std::string serialized = boost::json::serialize(*request.inputJSON);
    if (serialized.size() > 8 * 1024 * 1024)
    {
        return {Status::Code::S_400_BAD_REQUEST, "invalid_request", "Registration data is too large."};
    }
    const std::string digest = Core::Helpers::Crypto::calcSHA256(serialized);
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto it = sessions.find(id);
        if (it == sessions.end() || it->second.expires <= Clock::now() || it->second.busy || it->second.attempts >= 10)
        {
            return {Status::Code::S_409_CONFLICT, "session_busy", "This registration session is already in use."};
        }
        auto &session = it->second;
        // Bind the delay to the exact submitted data. Changing a unique value starts a fresh delay.
        if (session.digest != digest)
        {
            session.digest = digest;
            session.ready = Clock::now() + std::chrono::seconds(std::clamp(
                Globals::pConfig.get<int>("LoginPortal.Registration.AttemptDelaySeconds", 10), 1, 60));
        }
        if (Clock::now() < session.ready)
        {
            const auto remaining = std::chrono::duration<double>(session.ready - Clock::now()).count();
            return noStore({{"pending", true}, {"retryAfterSeconds", static_cast<int>(std::ceil(remaining))}});
        }
        session.busy = true;
    }
    Attempt attempt{id};
    auto *identity = Globals::getIdentityManager();
    std::map<std::string, ApplicationDef> apps;
    std::map<uint32_t, AuthenticationSlotDetails> slots;
    if (!configuration(apps, slots))
    {
        return {Status::Code::S_503_SERVICE_UNAVAILABLE, "registration_configuration", "Registration is not configured. Please contact an administrator."};
    }
    const auto &fieldsInput = JSON::MEMBER_OR_NULL(*request.inputJSON, "fieldValues");
    const auto &passwords = JSON::MEMBER_OR_NULL(*request.inputJSON, "credentials");
    if (!fieldsInput.is_object() || !passwords.is_object())
    {
        return {Status::Code::S_400_BAD_REQUEST, "invalid_request", "Account fields and credentials are required."};
    }
    const auto fields = identity->accounts->listAccountDetailFields();
    std::map<std::string, std::string> values;
    std::vector<std::string> logins;
    for (const auto &entry : fieldsInput.as_object())
    {
        const std::string name(entry.key());
        const auto field = fields.find(name);
        if (field == fields.end() || !availableField(field->second) || !entry.value().is_string())
        {
            return {Status::Code::S_400_BAD_REQUEST, "invalid_field", "An account field is invalid: " + name};
        }
        const std::string value(entry.value().as_string());
        if (!value.empty())
        {
            values[name] = value;
            if (field->second.isLoginIdentifier)
            {
                logins.push_back(value);
            }
        }
    }
    for (const auto &[name, field] : fields)
    {
        if (!field.isOptionalField && !values.count(name))
        {
            return {Status::Code::S_400_BAD_REQUEST, "required_field", "Please complete the required field: " + name};
        }
    }
    if (logins.empty())
    {
        return {Status::Code::S_400_BAD_REQUEST, "login_required", "At least one login identifier is required."};
    }
    std::map<uint32_t, Credential> credentials;
    if (passwords.as_object().size() != slots.size())
    {
        return {Status::Code::S_400_BAD_REQUEST, "invalid_credentials", "Complete every required credential."};
    }
    for (const auto &[slot, details] : slots)
    {
        const auto &input = JSON::MEMBER_OR_NULL(passwords, std::to_string(slot));
        std::string secret;
        if (details.isTextPasswordFunction())
        {
            secret = JSON::ASSTRING(input, "password", "");
            if (details.passwordFunction == HashFunction::PIN && (!request.clientRequest->networkClientInfo.isSecure || !PinCrypto::valid(secret, details.pinMinimumLength(), details.pinMaximumLength())))
            {
                return {Status::Code::S_400_BAD_REQUEST, "invalid_pin", "A valid PIN and HTTPS connection are required."};
            }
            if (details.passwordFunction != HashFunction::PIN && !RegistrationPolicy::validPassword(secret, details.strengthJSONValidator, logins))
            {
                return {Status::Code::S_400_BAD_REQUEST, "weak_password", "Password does not meet the requirements for: " + details.description};
            }
        }
        else
        {
            secret = JSON::ASSTRING(input, "secret", "");
            const std::string code(JSON::ASSTRING(input, "code", ""));
            if (!boost::regex_match(secret, boost::regex("[A-Z2-7]{16,128}")) ||
                !boost::regex_match(code, boost::regex("[0-9]{6}")) || !Core::Helpers::OTP::TOTP::verifyToken(secret, code))
            {
                return {Status::Code::S_400_BAD_REQUEST, "invalid_otp", "Verify the authenticator code for: " + details.description};
            }
        }
        credentials[slot] = identity->authController->createNewCredential(slot, secret, false);
        if (!details.isCompatible(credentials[slot].slotDetails))
        {
            return {Status::Code::S_409_CONFLICT, "configuration_changed", "The credential configuration changed. Restart registration to load the current requirements."};
        }
    }
    const bool confirmed = Globals::pConfig.get<bool>("LoginPortal.Registration.AutoConfirm", false);
    const auto result = identity->accounts->createAccount(0, AccountFlags(true, confirmed, false, false), client, "", apps, values, credentials);
    if (!result.success)
    {
        using DetailStatus = UpdateAccountDetailFieldValuesResult::Status;
        if (result.detailResult.status == DetailStatus::DUPLICATE_LOGIN_IDENTIFIER || result.detailResult.status == DetailStatus::DUPLICATE_UNIQUE_FIELD)
        {
            boost::json::object alternatives;
            auto conflicts = result.detailResult.duplicateFields;
            conflicts.insert(result.detailResult.uniqueInvalidFields.begin(), result.detailResult.uniqueInvalidFields.end());
            for (const auto &field : conflicts)
            {
                const auto suggestion = identity->accounts->suggestAvailableFieldValue(field, values.at(field));
                alternatives[field] = suggestion ? boost::json::value(*suggestion) : boost::json::value(nullptr);
            }
            APIReturn response{Status::Code::S_409_CONFLICT, "value_unavailable", "A unique value is already in use. Please choose another value."};
            response.responseJSON()->as_object()["suggestions"] = alternatives;
            response.addHeader("Cache-Control", "no-store");
            return response;
        }
        if (result.detailResult.status == DetailStatus::REGEX_VALIDATION_FAILED || result.detailResult.status == DetailStatus::IMAGE_VALIDATION_FAILED)
        {
            return {Status::Code::S_400_BAD_REQUEST, "invalid_field_value", "An account field does not meet its validation requirements."};
        }
        return {Status::Code::S_500_INTERNAL_SERVER_ERROR, "registration_failed", "The account could not be created. Please try again."};
    }
    attempt.success = true;
    return noStore({{"created", true}, {"confirmed", confirmed},
        {"message", confirmed ? "Your account is ready. You can now sign in." : "Your account was created and is awaiting administrator confirmation."}});
}
