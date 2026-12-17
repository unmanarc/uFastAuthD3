#include "credentialvalidator.h"
#include "IdentityManager/ds_authentication.h"
#include <Mantids30/Core/Helpers/totp.h>

#include <Mantids30/Core/Helpers/crypto.h>
#include <Mantids30/Core/Helpers/encoders.h>
#include <algorithm>
#include <array>
#include <openssl/hmac.h>

bool CredentialValidator::isValidTOTPSecret(std::string_view secret)
{
    return secret.size() >= 16 && secret.size() <= 128 &&
        std::all_of(secret.begin(), secret.end(), [](char c) {
            return std::string_view("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").find(c) != std::string_view::npos;
        });
}

bool CredentialValidator::isDistinctTOTPSecret(std::string_view primary, std::string_view candidate)
{
    if (!isValidTOTPSecret(candidate))
    {
        return false;
    }
    auto primaryKey = Mantids30::Core::Helpers::Encoders::decodeFromBase32(primary);
    auto candidateKey = Mantids30::Core::Helpers::Encoders::decodeFromBase32(candidate);
    std::array<unsigned char, 20> primaryDigest{}, candidateDigest{};
    unsigned int primarySize = 0, candidateSize = 0;
    constexpr std::string_view domain = "ufastauthd3:totp-identity:v1";
    // OpenSSL applies the same key normalization as TOTP, including zero padding and long-key hashing.
    const bool derived = !primaryKey.empty() && !candidateKey.empty() &&
        HMAC(EVP_sha1(), primaryKey.data(), static_cast<int>(primaryKey.size()), reinterpret_cast<const unsigned char *>(domain.data()),
             domain.size(), primaryDigest.data(), &primarySize) &&
        HMAC(EVP_sha1(), candidateKey.data(), static_cast<int>(candidateKey.size()), reinterpret_cast<const unsigned char *>(domain.data()),
             domain.size(), candidateDigest.data(), &candidateSize);
    const bool distinct = derived && primarySize == primaryDigest.size() && candidateSize == candidateDigest.size() &&
        CRYPTO_memcmp(primaryDigest.data(), candidateDigest.data(), primaryDigest.size()) != 0;
    OPENSSL_cleanse(primaryKey.data(), primaryKey.size());
    OPENSSL_cleanse(candidateKey.data(), candidateKey.size());
    OPENSSL_cleanse(primaryDigest.data(), primaryDigest.size());
    OPENSSL_cleanse(candidateDigest.data(), candidateDigest.size());
    return distinct;
}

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
                                                                   Mode authMode, bool *needsRehash, bool trackOTP)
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
        result = validateGAuth(std::string(accountUUID), storedCredential.hash, std::string(passwordInput), trackOTP);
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

AuthenticationResult CredentialValidator::validateGAuth(const std::string &accountUUID, const std::string &seed, const std::string &tokenInput, bool trackOTP)
{
    // Use the mutex to synchronize access to the cache and expirationQueue
    std::unique_lock<std::mutex> lock(cacheMutex);
    TokenCacheKey accountTokenKey = {accountUUID, tokenInput};

    // Check if the token is already in the cache and within the time limit

    if (useTokenCache && trackOTP)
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
        if (useTokenCache && trackOTP)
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
