#pragma once

#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Server/WebRESTFul/session.h>
#include <Mantids30/DataFormat/JWT/jwt.h>
#include <Mantids30/Core/Threads/garbagecollector.h>

#include <boost/json/object.hpp>
#include <mutex>
#include <string>
#include <unordered_map>

#include <Mantids30/DataFormat/JSON/json.h>
#include "ds_authentication.h"
#include "transient_auth_context.h"

struct TokenCacheKey
{
    bool operator==(const TokenCacheKey &x) const { return (x.accountUUID == accountUUID && x.token == token); }
    [[nodiscard]] size_t hash() const { return std::hash<std::string>{}(accountUUID) ^ std::hash<std::string>{}(token); }

    std::string accountUUID;
    std::string token;
};

// Define the specialization of std::hash for TokenCacheKey inside the Mantids30::Auth namespace
namespace std {
template<>
struct hash<TokenCacheKey>
{
    size_t operator()(const TokenCacheKey &key) const { return key.hash(); }
};
} // namespace std

struct ApplicationRole
{
    bool operator<(const ApplicationRole &x) const { return ((x.appName < appName) || (x.appName == appName && x.id < id)); }

    [[nodiscard]] boost::json::object toJSON() const
    {
        return boost::json::object{
            {"id",          id},
            {"description", description},
        };
    }

    std::string appName;
    std::string id;
    std::string description;
};

struct ApplicationScope
{
    bool operator<(const ApplicationScope &x) const { return (x.appName < appName || (x.appName == appName && x.id < id)); }

    [[nodiscard]] boost::json::object toJSON() const
    {
        return boost::json::object{
            {"id",          id},
            {"description", description},
        };
    }

    std::string appName, id;
    std::string description;
};

class CredentialValidator
{
public:
    CredentialValidator();
    virtual ~CredentialValidator() = default;
    /** @brief Accept the canonical Base32 seed format used by authenticator provisioning. */
    static bool isValidTOTPSecret(std::string_view secret);
    /** @brief Require a valid alternate seed with a different effective HMAC-SHA1 key, rejecting crypto failures. */
    static bool isDistinctTOTPSecret(std::string_view primary, std::string_view candidate);

    /**
     * @brief Returns the account confirmation token for a given account name.
     * @param accountUUID The name of the account to get the confirmation token for.
     * @return The confirmation token for the account.
     */
    virtual std::string getAccountConfirmationToken(std::string_view accountUUID) = 0;

    /**
     * @brief Returns the public data associated with an account's credential for a given account name and auth slot id.
     * @param accountUUID The name of the account to get the credential public data for.
     * @param slotId The password index to use for retrieving the account credential.
     * @return The public data associated with the account's credential.
     */
    virtual Credential getAccountCredentialPublicData(std::string_view accountUUID, uint32_t slotId) = 0;

    /**
     * @brief Authenticates a user's credential based on provided details and optional authentication context.
     *
     * This function validates the user's credentials, checking against account status, authentication policies,
     * and slot-based authentication schemes. It also supports additional authentication context for enhanced flexibility.
     * If authentication fails, the function increments the bad attempt counters for the account and authentication slot.
     *
     * @param clientDetails Contains session-related details for the client attempting authentication (e.g., IP address, session ID).
     * @param accountUUID The account name identifier to authenticate.
     * @param password The incoming password or credential to validate against stored data.
     * @param slotId The identifier for the specific authentication slot being used.
     * @param authMode Specifies the mode of authentication (e.g., plain text, hashed). Default is `Mode::PLAIN`.
     * @param challengeSalt Optional salt used in challenge-based authentication methods. Default is an empty string.
     * @param authContext (Optional) A shared pointer to an `TransientAuthenticationContext` object, which provides supplementary
     *        data for authentication, such as:
     *        - Application name (`appName`)
     *        - Authentication scheme ID (`schemeId`)
     *        - Slot scheme hash (`slotSchemeHash`)
     *        - Current slot position (`currentSlotPosition`)
     *        - List of authentication slots (`authSlots`)
     *        This is useful for multi-step or application-specific authentication workflows.
     *
     * @return `AuthenticationResult` Enum value indicating the result of the authentication attempt:
     *         - `NONE`: Authentication successful.
     *         - `ACCOUNT_NOT_IN_APP`: Account is not registered for the specified application.
     *         - `AUTH_SCHEME_EMPTY`: The authentication scheme has no associated slots.
     *         - `AUTH_SCHEME_CHANGED`: The slot scheme has changed, indicating a possible race condition.
     *         - `CREDENTIAL_INDEX_NOT_FOUND`: The specified slot ID or index is invalid.
     *         - `INVALID_ACCOUNT`: The account does not exist or is invalid.
     *         - `UNCONFIRMED_ACCOUNT`: The account is not confirmed.
     *         - `DISABLED_ACCOUNT`: The account is disabled or blocked.
     *         - `EXPIRED_ACCOUNT`: The account has expired or is considered abandoned.
     *         - Other `AuthenticationResult` codes depending on the implementation of `validateStoredCredential`.
     *
     * @note This function is virtual and must be implemented by derived classes.
     *       It provides a foundational interface for credential authentication in a slot-based system.
     *
     * @note On failure, the function ensures to increment bad attempt counters for the account and slot ID to
     *       enforce policies such as account locking or throttling after repeated failed attempts.
     */
    virtual AuthenticationResult authenticateCredential(const Mantids30::Server::WebRESTFul::Sessions::ClientDetails &clientDetails, std::string_view accountUUID, std::string_view password, const uint32_t &slotId,
                                                        const Mode &authMode = Mode::PLAIN, std::string_view challengeSalt = "", std::shared_ptr<TransientAuthenticationContext> authContext = nullptr)
        = 0;

    /**
     * @brief Validates an account scope for a given account name and application scope.
     * @param accountUUID The name of the account to validate the scope for.
     * @param applicationScope The application scope to validate.
     * @return true if the account scope is valid, false otherwise.
     */
    [[nodiscard]] virtual bool validateAccountApplicationScope(std::string_view accountUUID, const ApplicationScope &applicationScope) = 0;

    // Cleanup function to remove expired google authenticator tokens
    void cleanupExpiredTokens();
    // Static function to be called from the garbage collector.
    static void cleanupExpiredTokens(void *asv);

    [[nodiscard]] bool getUseTokenCache();
    void setUseTokenCache(bool newUseTokenCache);

protected:
    /**
     * @brief Validates a stored credential against an input password and challenge salt.
     * @param accountUUID any unique descriptor for the account (eg. UUID, UID, user)
     * @param storedCredential The stored credential to validate.
     * @param passwordInput The input password to use for validation.
     * @param challengeSalt The challenge salt to use for validation.
     * @param authMode The mode to use for authentication.
     * @param needsRehash Optional signal that successful verification requires a hash update.
     * @param trackOTP Whether ordinary OTP replay tracking applies; one-use emergency verifiers are consumed transactionally instead.
     * @return A reason indicating whether the stored credential was valid or not.
     */
    [[nodiscard]] AuthenticationResult validateStoredCredential(std::string_view accountUUID, const Credential &storedCredential, std::string_view passwordInput, std::string_view challengeSalt,
                                                                Mode authMode, bool *needsRehash = nullptr, bool trackOTP = true);

private:
    /**
     * @brief validateChallenge Validate the Challenge (SHA256(Pass+Salt))
     * @param passwordFromDB Incoming password from DB
     * @param challengeInput Challenge Input SHA256(Pass+Salt)
     * @param challengeSalt Challenge Salt (Random Value generated by your app, take the security considerations)
     * @return Authentication Response AuthenticationResult (authenticated or bad password)
     */
    [[nodiscard]] AuthenticationResult validateChallenge(std::string_view passwordFromDB, std::string_view challengeInput, std::string_view challengeSalt);

    /**
    * @brief Validates a Google Authenticator token for a given account and seed.
    *
    * This function validates the Google Authenticator token by comparing it with the expected token
    * generated using the account name and seed. If the token matches, the function returns true; otherwise, it returns false.
    *
    * @param accountUUID The account name associated with the token.
    * @param seed        The secret seed used for generating the token.
    * @param tokenInput  The Google Authenticator token to be validated.
    * @param trackOTP    Whether to check and record ordinary OTP replay state.
    *
    * @return True if the token is valid, false otherwise.
    */
    [[nodiscard]] AuthenticationResult validateGAuth(const std::string &accountUUID, const std::string &seed, const std::string &tokenInput, bool trackOTP);

    // Add a cache to store used tokens with timestamps
    std::unordered_map<TokenCacheKey, time_t> usedTokensCache;

    // Ordered data structure to efficiently remove expired tokens
    std::multimap<time_t, TokenCacheKey> expirationQueue;

    // Mutex for synchronizing access to the cache and expirationQueue
    std::mutex cacheMutex;

    // Garbage collector for authentication tokens cache...
    Mantids30::Core::Threads::GarbageCollector usedTokensCacheGC;

    bool useTokenCache = true;
};
