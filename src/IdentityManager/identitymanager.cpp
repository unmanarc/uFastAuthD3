#include "identitymanager.h"
#include "IdentityManager/ds_account.h"
#include "IdentityManager/ds_application.h"
#include "globals.h"
#include <algorithm>
#include <boost/regex.hpp>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/stat.h>

#include "defs.h"

#ifdef WIN32
#include <windows.h>
#endif

using namespace Mantids30;
using namespace Mantids30::DataFormat;
using namespace Mantids30::Runtime::Logs;

bool AccountDetailField::acceptsLoginIdentifier(std::string_view value) const
{
    if (!isLoginIdentifier || fieldType == "IMAGE" || value.empty())
    {
        return false;
    }
    const std::string validator(getRegexpValidatorText());
    if (validator.empty())
    {
        return true;
    }
    try
    {
        // Match the whole input, including for validators without explicit anchors.
        return boost::regex_match(value.begin(), value.end(), boost::regex(validator));
    }
    catch (const boost::regex_error &)
    {
        return false;
    }
    catch (const std::runtime_error &)
    {
        // Regex complexity failures must reject input instead of escaping the request handler.
        return false;
    }
}

bool IdentityManager::Accounts::isValidLoginIdentifier(std::string_view accountName)
{
    const auto fields = listAccountDetailFields();
    return std::any_of(fields.begin(), fields.end(), [accountName](const auto &entry) {
        return entry.second.acceptsLoginIdentifier(accountName);
    });
}

IdentityManager::~IdentityManager()
{
    delete accounts;
    delete applicationRoles;
    delete applications;
    delete authController;
    delete applicationActivities;
}

bool IdentityManager::isAccountActiveAndValidForApp(std::string_view accountUUID, std::string_view appName, AuthenticationResult &reason, bool checkValidAppAccount) const
{
    // First, check if the account is disabled, unconfirmed, or expired.
    AccountFlags accountFlags = accounts->getAccountFlags(accountUUID);

    if (!accountFlags.enabled || accountFlags.blocked)
    {
        reason = AuthenticationResult::DISABLED_ACCOUNT;
        return false;
    }
    else if (!accountFlags.confirmed)
    {
        reason = AuthenticationResult::UNCONFIRMED_ACCOUNT;
        return false;
    }
    else if (accounts->isAccountExpired(accountUUID))
    {
        reason = AuthenticationResult::EXPIRED_ACCOUNT;
        return false;
    }

    // If checkValidAppAccount is true, check if the account is valid for the specified application.
    if (checkValidAppAccount && !applications->validateApplicationAccount(appName, accountUUID))
    {
        reason = AuthenticationResult::ACCOUNT_NOT_IN_APP;
        return false;
    }

    // If all checks pass, the account is valid for refreshing the token.
    return true;
}

bool createPassFile(std::string_view sInitPW)
{
#ifndef WIN32
    std::string initPassOutFile = "/tmp/syspwd-" + *Mantids30::Core::Helpers::Random::createRandomString(8);
#else
    char tempPath[MAX_PATH + 1];
    GetTempPathA(MAX_PATH, tempPath);
    std::string initPassOutFile = tempPath + "\\syspwd-" + Mantids30::Core::Helpers::Random::createRandomString(8) + ".txt";
#endif
    std::ofstream ofstr(initPassOutFile);
    if (ofstr.fail())
    {
        LOG_APP->log0(__func__, LogLevel::CRITICAL, "Failed to save the password account.");
        return false;
    }
#ifndef WIN32
    if (chmod(initPassOutFile.c_str(), 0600) != 0)
    {
        LOG_APP->log0(__func__, LogLevel::WARNING, "Failed to chmod the password file (be careful with this file and content).");
    }
#else
    LOG_APP->log0(__func__, LogLevel::WARNING, "Initial password was saved without special owner read-only privileges (be careful).");
#endif
    ofstr << sInitPW;
    ofstr.close();
    LOG_APP->log0(__func__, LogLevel::INFO, "File '%s' created with the super-user password. Login and change it immediately", initPassOutFile.c_str());
    return true;
}

bool IdentityManager::initializeAdminAccountWithPasswordIfNotExist(const uint32_t &schemeId, bool forceIfExist) const
{
    ClientDetails clientDetails;
    std::string performedByUUID = "00000000-0000-4000-8000-000000000000"; // nobody (initialization)
    std::string accountUUID;
    std::string adminPW;

    if (!forceIfExist && accounts->hasValidAdminAccount())
    {
        // Already exist.
        LOG_APP->log0(__func__, LogLevel::DEBUG, "Admin account already exists. Not creating a new one");
        return true;
    }


    const std::string adminBaseName = "admin";
    int i = 0;

    for (size_t i = 0; i < 100; i++)
    {
        std::string adminUsername = adminBaseName;
        if (i != 0)
        {
            adminUsername += std::to_string(i);
        }

        std::optional<std::string> _accountUUID = accounts->createAdminAccount(clientDetails,adminUsername, performedByUUID);

        if (_accountUUID.has_value())
        {
            LOG_APP->log0(__func__, LogLevel::WARNING, "New admin account '%s'/'%s' successfully created.", _accountUUID.value().c_str(), adminUsername.c_str() );

            if (!authController->setAccountPasswordOnScheme(clientDetails, performedByUUID, _accountUUID.value(), &adminPW, schemeId))
            {
                LOG_APP->log0(__func__, LogLevel::CRITICAL, "Failed to create the password on the account '%s'.", accountUUID.c_str());
                return false;
            }

            createPassFile(adminPW);
            return true;
        }
    }

    LOG_APP->log0(__func__, LogLevel::CRITICAL, "Unable to create admin account.");
    return false;
}

/** @brief Initialize a built-in application and seed missing portal icons without replacing custom branding. */
bool IdentityManager::initializeApplicationWithScheme(std::string_view appName, std::string_view appDescription, std::string_view appURL, const uint32_t &schemeId, bool *alreadyExist) const
{
    bool result = true;
    ClientDetails clientDetails;
    std::string performedByUUID = "00000000-0000-4000-8000-000000000000"; // nobody (initialization)

    if (!applications->doesApplicationExist(appName))
    {
        Applications::ApplicationAttributes attributes;
        attributes.enrollOnRegistration = appName == IAM_USRPORTAL_APPNAME;
        result = result
            && applications->createApplication(clientDetails, performedByUUID, appName, appDescription, appURL, *Mantids30::Core::Helpers::Random::createRandomString(32), performedByUUID,
                                               attributes, true);
        *alreadyExist = false;
    }
    else
    {
        *alreadyExist = true;
    }

    // Backfill existing installations as well as newly created portals. An icon-only
    // patch preserves any configured logo, and custom icons take precedence.
    const auto defaultIcon = ApplicationBranding::defaultIcon(appName);
    if (result && defaultIcon)
    {
        const auto branding = applications->getApplicationBranding(appName);
        if (!branding)
        {
            return false;
        }
        if (!branding->icon || branding->icon->empty())
        {
            ApplicationBranding patch;
            patch.icon = *defaultIcon;
            result = applications->updateApplicationBranding(clientDetails, performedByUUID, appName, patch);
        }
    }

    return result;
}

std::optional<std::string> IdentityManager::Accounts::createAdminAccount(const ClientDetails &clientDetails, std::string_view accountName, std::string_view performedByUUID)
{
    // si no hay username... crear campo username.
    std::map<std::string, AccountDetailField> detailFields = listAccountDetailFields();
    if (!detailFields.count("USERNAME"))
    {
        AccountDetailField field;
        field.description = "Login Username";
        field.fieldType = "TEXTLINE";
        field.isLoginIdentifier = true;
        field.isOptionalField = false;
        field.isUnique = true;
        // extendedAttributes is a boost::json::value: it must first be an object,
        // and each sub-object ("security"/"behavior") created explicitly. Chained
        // indexing on a null value is UB in boost::json.
        boost::json::object extAttrs{
            {"security", boost::json::object{
                {"canUserEdit", true},
                {"canUserView", true},
            }},
            {"behavior", boost::json::object{
                {"regexpValidator", "^[a-zA-Z0-9_]+$"},
            }},
        };
        field.extendedAttributes = extAttrs;
        if (!createAccountDetailField(clientDetails, performedByUUID, "USERNAME", field))
        {
            LOG_APP->log0(__func__, LogLevel::CRITICAL, "Error creating admin account (CREATE_USERNAME_DETAIL_FIELD).");
            return std::nullopt;
        }
    }

    AccountFlags accountFlags;
    accountFlags.confirmed = true;
    accountFlags.enabled = true;
    accountFlags.admin = true;
    accountFlags.blocked = false;

    ApplicationDef x;

    CreateAccountResult result = createAccount(0, accountFlags, {}, performedByUUID, {{IAM_LOGINPORTAL_APPNAME, {true}}, {IAM_ADMPORTAL_APPNAME, {true}}, {IAM_USRPORTAL_APPNAME, {true}}},
                                               {{"USERNAME", std::string(accountName)}});
    if (result.success)
    {
        return result.accountUUID;
    }

    return std::nullopt;
}

std::shared_ptr<Mantids30::DataFormat::JWT> IdentityManager::Applications::getAppJWTValidator(std::string_view appName)
{
    // Obtain data from the DB:
    ApplicationAuthSettings appAuthSettings = getAuthSettingsFromApplication(appName);
    std::string validationKey = getWebLoginJWTValidationKeyForApplication(appName);

    if (appAuthSettings.appName != appName)
    {
        // Failed to load token properties.
        return nullptr;
    }

    if (validationKey.empty())
    {
        // Failed to load validation Key.
        return nullptr;
    }

    // Validate the JWT Algorithm....
    if (!Mantids30::DataFormat::JWT::isAlgorithmSupported(appAuthSettings.getSignAlgorithm()))
    {
        // Failed to validate the algorithm type.
        return nullptr;
    }

    // Setup the JWT validator:
    Mantids30::DataFormat::JWT::AlgorithmDetails algorithmDetails = Mantids30::DataFormat::JWT::AlgorithmDetails(appAuthSettings.getSignAlgorithm().c_str());
    std::shared_ptr<Mantids30::DataFormat::JWT> jwtValidator = std::make_shared<Mantids30::DataFormat::JWT>(algorithmDetails.algorithm);

    if (algorithmDetails.isUsingHMAC)
    {
        jwtValidator->setSharedSecret(validationKey);
    }
    else
    {
        jwtValidator->setPublicSecret(validationKey);
    }

    return jwtValidator;
}

std::shared_ptr<Mantids30::DataFormat::JWT> IdentityManager::Applications::getAppJWTSigner(std::string_view appName)
{
    // Obtain data from the DB:
    ApplicationAuthSettings appAuthSettings = getAuthSettingsFromApplication(appName);
    std::string validationKey = getWebLoginJWTValidationKeyForApplication(appName);
    std::string signingKey = getWebLoginJWTSigningKeyForApplication(appName);

    if (appAuthSettings.appName == appName && !validationKey.empty() && !signingKey.empty())
    {
        // Validate the JWT....
        Mantids30::DataFormat::JWT::AlgorithmDetails algorithmDetails = Mantids30::DataFormat::JWT::AlgorithmDetails(appAuthSettings.getSignAlgorithm().c_str());
        std::shared_ptr<Mantids30::DataFormat::JWT> jwtSigner = std::make_shared<Mantids30::DataFormat::JWT>(algorithmDetails.algorithm);

        if (algorithmDetails.isUsingHMAC)
        {
            jwtSigner->setSharedSecret(signingKey);
        }
        else
        {
            jwtSigner->setPrivateSecret(signingKey);
            jwtSigner->setPublicSecret(validationKey);
        }

        return jwtSigner;
    }

    return nullptr;
}

IdentityManager::AuthController::AuthController(IdentityManager *parent)
{
    m_authLogGC.setGarbageCollectorInterval(60000); // Check every 60 seconds
    m_authLogGC.startGarbageCollector(markExpiredAuthLogSessions, this, "GC:AuthLogSessions");
    m_parent = parent;
}
