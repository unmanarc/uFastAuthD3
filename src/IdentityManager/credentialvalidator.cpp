#include "credentialvalidator.h"
#include "IdentityManager/ds_authentication.h"
#include <Mantids30/Core/Helpers/totp.h>

#include <Mantids30/Core/Helpers/crypto.h>
#include <Mantids30/Core/Helpers/encoders.h>

CredentialValidator::CredentialValidator()
{
    usedTokensCacheGC.setGarbageCollectorInterval(5000);
    usedTokensCacheGC.startGarbageCollector(cleanupExpiredTokens, this, "GC:TokensCache");
}

void CredentialValidator::cleanupExpiredTokens()
{
    std::unique_lock<std::mutex> lock(cacheMutex);

    if (useTokenCache)
    {
        time_t now = time(nullptr);
        while (!expirationQueue.empty() && (now - expirationQueue.begin()->first) >= 90)
        {
            usedTokensCache.erase(expirationQueue.begin()->second);
            expirationQueue.erase(expirationQueue.begin());
        }
    }
}

void CredentialValidator::cleanupExpiredTokens(void *asv)
{
    CredentialValidator *_asv = static_cast<CredentialValidator *>(asv);
    _asv->cleanupExpiredTokens();
}

AuthenticationResult CredentialValidator::validateStoredCredential(std::string_view accountUUID, const Credential &storedCredential, std::string_view passwordInput, std::string_view challengeSalt,
                                                                   Mode authMode, bool *needsRehash)
{
    if (needsRehash)
    {
        *needsRehash = false;
    }
    AuthenticationResult result = AuthenticationResult::NOT_IMPLEMENTED;
    //  bool saltedHash = false;
    std::string toCompare;

    if (!storedCredential.slotDetails.passwordFunction.has_value())
    {
        return AuthenticationResult::INTERNAL_ERROR;
    }

    switch (static_cast<HashFunction>(storedCredential.slotDetails.passwordFunction.value()))
    {
    case HashFunction::PLAIN:
    {
        toCompare = passwordInput;
    }
    break;
    case HashFunction::SHA256:
    {
        toCompare = Mantids30::Core::Helpers::Crypto::calcSHA256(passwordInput);
    }
    break;
    case HashFunction::SHA512:
    {
        toCompare = Mantids30::Core::Helpers::Crypto::calcSHA512(passwordInput);
    }
    break;
    case HashFunction::SSHA256:
    {
        toCompare = Mantids30::Core::Helpers::Crypto::calcSSHA256(passwordInput, storedCredential.ssalt);
        // saltedHash = true;
    }
    break;
    case HashFunction::SSHA512:
    {
        toCompare = Mantids30::Core::Helpers::Crypto::calcSSHA512(passwordInput, storedCredential.ssalt);
        //saltedHash = true;
    }
    break;
    case HashFunction::PIN:
    {
        bool credentialNeedsRehash = false;
        result = authMode == Mode::PLAIN && PinCrypto::verify(accountUUID, passwordInput, storedCredential.hash, credentialNeedsRehash, storedCredential.slotDetails.pinMinimumLength(), storedCredential.slotDetails.pinMaximumLength())
            ? AuthenticationResult::AUTHENTICATED : AuthenticationResult::AUTHENTICATION_FAILED;
        if (needsRehash && result == AuthenticationResult::AUTHENTICATED)
        {
            *needsRehash = credentialNeedsRehash;
        }
        goto skipAuthMode;
    }
    case HashFunction::GAUTHTIME:
        result = validateGAuth(std::string(accountUUID), storedCredential.hash, std::string(passwordInput)); // GAuth Time Based Token comparisson (seed,token)
        goto skipAuthMode;
    }

    switch (authMode)
    {
    case Mode::PLAIN:
        result = storedCredential.hash == toCompare ? AuthenticationResult::AUTHENTICATED : AuthenticationResult::AUTHENTICATION_FAILED; // 1-1 comparisson
        break;
    case Mode::CHALLENGE:
        result = validateChallenge(storedCredential.hash, passwordInput, challengeSalt);
        break;
    }

skipAuthMode:;

    if (storedCredential.isExpired() && result == AuthenticationResult::AUTHENTICATED)
    {
        result = AuthenticationResult::EXPIRED_CREDENTIAL;
    }

    // An explicit reset requirement takes precedence over skippable expiration.
    if (storedCredential.mustChange && IS_CREDENTIAL_AUTHENTICATED(result))
    {
        result = AuthenticationResult::MUST_CHANGE_CREDENTIAL;
    }

    return result;
}

AuthenticationResult CredentialValidator::validateChallenge(std::string_view passwordFromDB, std::string_view challengeInput, std::string_view challengeSalt)
{
    return challengeInput == Mantids30::Core::Helpers::Crypto::calcSHA256(std::string(passwordFromDB) + std::string(challengeSalt)) ? AuthenticationResult::AUTHENTICATED : AuthenticationResult::AUTHENTICATION_FAILED;
}

AuthenticationResult CredentialValidator::validateGAuth(const std::string &accountUUID, const std::string &seed, const std::string &tokenInput)
{
    // Use the mutex to synchronize access to the cache and expirationQueue
    std::unique_lock<std::mutex> lock(cacheMutex);
    TokenCacheKey accountTokenKey = {accountUUID, tokenInput};

    // Check if the token is already in the cache and within the time limit

    if (useTokenCache)
    {
        std::unordered_map<TokenCacheKey, time_t>::iterator cacheEntry = usedTokensCache.find(accountTokenKey);
        if (cacheEntry != usedTokensCache.end())
        {
            time_t tokenTimestamp = cacheEntry->second;
            time_t now = time(nullptr);
            time_t elapsedSeconds = now - tokenTimestamp;

            if (elapsedSeconds < 90)
            {
                // Token Already Used.
                return AuthenticationResult::AUTHENTICATION_FAILED;
            }
        }
    }

    // Verify the token and update the cache and expirationQueue if successful
    if (Mantids30::Core::Helpers::OTP::TOTP::verifyToken(seed, tokenInput))
    {
        // Add token to cache:
        if (useTokenCache)
        {
            time_t now = time(nullptr);
            usedTokensCache[accountTokenKey] = now;
            expirationQueue.insert({now, accountTokenKey});
        }
        return AuthenticationResult::AUTHENTICATED;
    }
    else
    {
        return AuthenticationResult::AUTHENTICATION_FAILED;
    }
}

bool CredentialValidator::getUseTokenCache()
{
    std::unique_lock<std::mutex> lock(cacheMutex);
    return useTokenCache;
}

void CredentialValidator::setUseTokenCache(bool newUseTokenCache)
{
    std::unique_lock<std::mutex> lock(cacheMutex);
    useTokenCache = newUseTokenCache;
    if (!useTokenCache)
    {
        usedTokensCache.clear();
        expirationQueue.clear();
    }
}
