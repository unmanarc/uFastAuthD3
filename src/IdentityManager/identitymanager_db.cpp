#include "identitymanager_db.h"
#include "accountimage.h"
#include "ds_security_events.h"
#include "globals.h"
#include <Mantids30/Core/Memory/a_int32.h>
#include <Mantids30/Core/Memory/a_string.h>
#include <Mantids30/Core/Memory/a_uint32.h>

using namespace Mantids30::Runtime;
using namespace Mantids30;

IdentityManager_DB::IdentityManager_DB(Mantids30::DB::Common::SQLConnector *_SQLDirConnection)
{
    applications = new Applications_DB(this);
    accounts = new Accounts_DB(this);
    applicationRoles = new ApplicationRoles_DB(this);
    applicationActivities = new ApplicationActivities_DB(this);
    applicationScopes = new ApplicationScopes_DB(this);
    authController = new AuthController_DB(this);

    //    _SQLDirConnection->setThrowCPPErrorOnQueryFailure(true);
    m_sqlConnector = _SQLDirConnection;
}

bool IdentityManager_DB::initializeDatabase()
{
    const std::vector<std::string_view> sqlStatements = {
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accounts` (
                                             `accountUUID`           CHAR(36)        NOT NULL,
                                             `creation`              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `creator`               CHAR(36)        DEFAULT NULL,
                                             `expiration`            DATETIME        NOT NULL,
                                             `isAdmin`               BOOLEAN         NOT NULL,
                                             `isEnabled`             BOOLEAN         NOT NULL,
                                             `isBlocked`             BOOLEAN         NOT NULL,
                                             `isAccountConfirmed`    BOOLEAN         NOT NULL,
                                             `isDeleted`             BOOLEAN         NOT NULL DEFAULT FALSE,
                                             PRIMARY KEY(`accountUUID`)
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`inactivityExtensions` (
                                               `accountUUID` CHAR(36) NOT NULL,
                                               `validUntil`  DATETIME NOT NULL,
                                               PRIMARY KEY(`accountUUID`),
                                               FOREIGN KEY(`accountUUID`) REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                           );)",
        R"(CREATE TABLE IF NOT EXISTS iam.accountDetailFieldGroups (
            groupName VARCHAR(256) NOT NULL PRIMARY KEY,
            orderPriority INTEGER NOT NULL
        );)",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountDetailFields` (
                                             `fieldName`                     VARCHAR(256)   NOT NULL,
                                             `fieldDescription`              VARCHAR(4096)  NOT NULL,
                                             `fieldType`                     VARCHAR(256)   NOT NULL DEFAULT 'TEXTLINE',
                                             `isUnique`                      BOOLEAN        NOT NULL DEFAULT FALSE,
                                             `isOptionalField`               BOOLEAN        NOT NULL DEFAULT TRUE,
                                             `isLoginIdentifier`             BOOLEAN        NOT NULL DEFAULT FALSE,
                                             `jsonExtendedAttribs`           TEXT           DEFAULT NULL,
                                             `f_groupName`                   VARCHAR(256)   NOT NULL CHECK(length(trim(f_groupName)) > 0),
                                             `orderPriority`                 INTEGER        NOT NULL,
                                              FOREIGN KEY(`f_groupName`) REFERENCES accountDetailFieldGroups(`groupName`) ON UPDATE CASCADE ON DELETE RESTRICT,
                                              PRIMARY KEY(`fieldName`)
                                                                        );
                                       )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountDetailValues` (
                                              `f_accountUUID`           CHAR(36)  NOT NULL,
                                              `f_fieldName`             VARCHAR(256)  NOT NULL,
                                              `value`                   TEXT DEFAULT NULL,
                                              `lastUpdate`              DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                              FOREIGN KEY(`f_accountUUID`)   REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                              PRIMARY KEY(`f_accountUUID`,`f_fieldName`)
                                                                        );
                                       )",
        "CREATE INDEX IF NOT EXISTS iam.idx_accountDetailFields_groupName ON accountDetailFields(f_groupName);",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applications` (
                                              `appName`                                VARCHAR(256)  NOT NULL,
                                              `f_appCreatorAccountUUID`                CHAR(36)  NOT NULL,
                                              `appDescription`                         VARCHAR(4096) NOT NULL,
                                              `apiKey`                                 VARCHAR(512)  NOT NULL,
                                              `appAttributesJSON`                      TEXT NOT NULL DEFAULT '{"canAdminModifyApplicationSecurityContext":false,"canUserAutoRegister":false,"useEmbeddedInPortalAuthentication":false,"appSyncEnabled":true,"appSyncCanRetrieveAppAccountsList":true,"allowKeepMeSignedIn":false}',
                                              `appIcon`                                BLOB DEFAULT NULL,
                                              `appLogo`                                BLOB DEFAULT NULL,
                                               FOREIGN KEY(`f_appCreatorAccountUUID`) REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                               PRIMARY KEY(`appName`)
                                               UNIQUE(`apiKey`)
                                                                         );
                                     )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationsWebLoginAllowedRedirectURIs` (
                                             `f_appName`                VARCHAR(256)  NOT NULL,
                                             `loginRedirectURI`         VARCHAR(4096) NOT NULL,
                                              FOREIGN KEY(`f_appName`)  REFERENCES applications(`appName`) ON DELETE CASCADE
                                              PRIMARY KEY(`f_appName`,`loginRedirectURI`)
                                                                        );
                                    )",

        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationsWebLoginDefaultRedirectURI` (
                                             `f_appName`               VARCHAR(256)  NOT NULL,
                                             `f_loginRedirectURI`      VARCHAR(4096) NOT NULL,
                                             `lastUpdated`             DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             PRIMARY KEY(`f_appName`),
                                             FOREIGN KEY(`f_appName`)   REFERENCES applications(`appName`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_appName`,`f_loginRedirectURI`) REFERENCES applicationsWebLoginAllowedRedirectURIs(`f_appName`,`loginRedirectURI`) ON DELETE CASCADE
                                                                        );
                                    )",

        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationsLoginCallbackURI` (
                                             `f_appName`             VARCHAR(256)  NOT NULL,
                                             `callbackURI`           VARCHAR(4096) NOT NULL,
                                              FOREIGN KEY(`f_appName`)   REFERENCES applications(`appName`) ON DELETE CASCADE,
                                              PRIMARY KEY(`f_appName`,`callbackURI`)
                                              UNIQUE(`f_appName`)
                     );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationActivities` (
                                             `f_appName`             VARCHAR(256)  NOT NULL,
                                             `activityName`          VARCHAR(256)  NOT NULL,
                                             `parentActivity`        VARCHAR(256)  DEFAULT NULL,
                                             `description`           VARCHAR(4096) NOT NULL,
                                             `defaultSchemeId` INTEGER DEFAULT NULL,
                                              FOREIGN KEY(`f_appName`)   REFERENCES applications(`appName`) ON DELETE CASCADE
                                              PRIMARY KEY(`f_appName`,`activityName`)
                     );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationsWebLoginOrigins` (
                                             `f_appName`             VARCHAR(256)  NOT NULL,
                                             `originUrl`              VARCHAR(2048) NOT NULL,
                                             FOREIGN KEY(`f_appName`)   REFERENCES applications(`appName`) ON DELETE CASCADE
                                             PRIMARY KEY(`f_appName`,`originUrl`)
                                                                        );
                                        )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationsAuthSettings` (
                                             `f_appName`                       VARCHAR(256)    NOT NULL,
                                             `accessTokenSigningKey`           TEXT DEFAULT NULL,
                                             `accessTokenValidationKey`        TEXT DEFAULT NULL,
                                             `tokensConfigJSON`                TEXT NOT NULL DEFAULT '{ "signAlgorithm" : "HS256", "includeApplicationScopes" : true, "includeBasicAccountInfo" : true, "allowRefreshTokenRenovation" : true, "accessToken" : { "useSessionCookiesByDefault" : true, "path" : "/", "timeout" : 300 }, "refreshToken" : { "path" : "/auth", "timeout" : 2592000 } }',
                                             `sessionConfigJSON`               TEXT NOT NULL DEFAULT '{}',
                                             FOREIGN KEY (`f_appName`) REFERENCES applications(`appName`) ON DELETE CASCADE,
                                             PRIMARY KEY (`f_appName`)
                                                                         );
                                     )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationScopes` (
                                             `f_appName`               VARCHAR(256) NOT NULL,
                                             `scopeId`                 VARCHAR(256) NOT NULL,
                                             `description`             VARCHAR(4096),
                                             PRIMARY KEY(`f_appName`,`scopeId`),
                                             FOREIGN KEY(`f_appName`)   REFERENCES applications(`appName`) ON DELETE CASCADE
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationAccounts` (
                                             `f_accountUUID`       CHAR(36)    NOT NULL,
                                             `f_appName`           VARCHAR(256)    NOT NULL,
                                             `isAppAdmin`          BOOLEAN NOT NULL DEFAULT FALSE,
                                             `enrollmentDate`      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             PRIMARY KEY(`f_accountUUID`,`f_appName`),
                                             FOREIGN KEY(`f_accountUUID`) REFERENCES accounts(`accountUUID`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_appName`)  REFERENCES applications(`appName`) ON DELETE CASCADE
                                                                        );
                                    )",

        R"(CREATE TABLE IF NOT EXISTS `iam`.`authenticationSchemes` (
                                            `schemeId`          INTEGER PRIMARY KEY AUTOINCREMENT,
                                            `description`       VARCHAR(4096) NOT NULL
                     );     )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`defaultAuthScheme` (
                                             `id` INTEGER PRIMARY KEY DEFAULT 1,
                                             `f_defaultSchemeId` INTEGER NOT NULL,
                                             `lastUpdated` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (`f_defaultSchemeId`) REFERENCES `authenticationSchemes`(`schemeId`) ON DELETE CASCADE,
            CHECK (`id` = 1)
            );)",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationActivitiesAuthSchemes` (
                                             `f_appName`             VARCHAR(256)  NOT NULL,
                                             `f_activityName`        VARCHAR(256)  NOT NULL,
                                             `f_schemeId`            INTEGER       NOT NULL,
                                              FOREIGN KEY(`f_appName`,`f_activityName`)   REFERENCES applicationActivities(`f_appName`,`activityName`) ON DELETE CASCADE
                                              FOREIGN KEY(`f_schemeId`) REFERENCES authenticationSchemes(`schemeId`) ON DELETE CASCADE,
                                              PRIMARY KEY(`f_appName`,`f_activityName`,`f_schemeId`)
                     );    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`authenticationSlots` (
                                             `slotId`                        INTEGER PRIMARY KEY AUTOINCREMENT,
                                             `description`                   VARCHAR(4096) NOT NULL,
                                             `function`                      INTEGER       DEFAULT 0,
                                             `defaultExpirationSeconds`      INTEGER       DEFAULT 0,
                                             `canSkipWhenExpired`            BOOLEAN       NOT NULL DEFAULT FALSE,
                                             `strengthJSONValidator`         TEXT          NOT NULL,
                                             `totp2FAStepsToleranceWindow`  INTEGER         DEFAULT 0
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`authenticationSchemeUsedSlots` (
                                            `f_schemeId`             INTEGER        NOT NULL,
                                            `f_slotId`               INTEGER        NOT NULL,
                                            `orderPriority`          INTEGER        NOT NULL,
                                            `optional`               BOOLEAN        NOT NULL,
                                             FOREIGN KEY(`f_schemeId`) REFERENCES authenticationSchemes(`schemeId`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_slotId`) REFERENCES authenticationSlots(`slotId`) ON DELETE CASCADE,
                                             PRIMARY KEY(`f_schemeId`,`f_slotId`)
                     );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountManagers` (
                                             `f_accountUUIDManager`    CHAR(36)    NOT NULL,
                                             `f_accountUUIDManaged`    CHAR(36)    NOT NULL,
                                             PRIMARY KEY(`f_accountUUIDManager`,`f_accountUUIDManaged`),
                                             FOREIGN KEY(`f_accountUUIDManager`)   REFERENCES accounts(`accountUUID`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_accountUUIDManaged`)   REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountsActivationToken` (
                                             `f_accountUUID`         CHAR(36) NOT NULL,
                                             `confirmationToken`     VARCHAR(256) NOT NULL,
                                             PRIMARY KEY(`f_accountUUID`),
                                             FOREIGN KEY(`f_accountUUID`) REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountsBlockToken` (
                                             `f_accountUUID`         CHAR(36) NOT NULL,
                                             `blockToken`            VARCHAR(256) NOT NULL,
                                             `lastAccess`            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             PRIMARY KEY(`f_accountUUID`),
                                             FOREIGN KEY(`f_accountUUID`) REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`accountCredentials` (
                                             `f_AuthSlotId`                 INTEGER         NOT NULL,
                                             `f_accountUUID`                CHAR(36)        NOT NULL,
                                             `hash`                         VARCHAR(256)    NOT NULL,
                                             `expiration`                   DATETIME        DEFAULT NULL,
                                             `salt`                         VARCHAR(256)            ,
                                             `mustChange`                   BOOLEAN         NOT NULL DEFAULT 0,
                                             `isLocked`                     BOOLEAN         NOT NULL DEFAULT 0,
                                             `badAttempts`                  INTEGER         NOT NULL DEFAULT 0,
                                             `lastChange`                   DATETIME        DEFAULT CURRENT_TIMESTAMP NOT NULL,

                                             PRIMARY KEY(`f_AuthSlotId`,`f_accountUUID`),
                                             FOREIGN KEY(`f_AuthSlotId`)      REFERENCES authenticationSlots(`slotId`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_accountUUID`)        REFERENCES accounts(`accountUUID`) ON DELETE CASCADE
                                                                        );
                                    )",
        // Emergency verifiers belong to a configured credential, never to an empty slot.
        R"(CREATE TABLE IF NOT EXISTS iam.accountDuressCredentials (
            f_AuthSlotId INTEGER NOT NULL,
            f_accountUUID CHAR(36) NOT NULL,
            hash TEXT NOT NULL,
            salt VARCHAR(256) NOT NULL,
            PRIMARY KEY(f_AuthSlotId, f_accountUUID),
            FOREIGN KEY(f_AuthSlotId, f_accountUUID)
                REFERENCES accountCredentials(f_AuthSlotId, f_accountUUID) ON DELETE CASCADE
        );)",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationRoles` (
                                             `f_appName`                 VARCHAR(256) NOT NULL,
                                             `roleName`                  VARCHAR(256) NOT NULL,
                                             `roleDescription`           VARCHAR(4096),
                                             FOREIGN KEY(`f_appName`) REFERENCES applications(`appName`) ON DELETE CASCADE,
                                             PRIMARY KEY(`roleName`,`f_appName`)
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`defaultAppRoleWhenRegistering` (
                                             `f_appName`                 VARCHAR(256) NOT NULL,
                                             `f_roleName` VARCHAR(256) NOT NULL,
                                             PRIMARY KEY(`f_appName`,`f_roleName`),
                                             FOREIGN KEY(`f_appName`) REFERENCES applications(`appName`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_roleName`, `f_appName`) REFERENCES applicationRoles(`roleName`, `f_appName`) ON DELETE CASCADE
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationRolesAccounts` (
                                             `f_appName`                VARCHAR(256) NOT NULL,
                                             `f_roleName`               VARCHAR(256) NOT NULL,
                                             `f_accountUUID`            CHAR(36) NOT NULL,
                                             FOREIGN KEY(`f_roleName`,`f_appName`)      REFERENCES applicationRoles(`roleName`,`f_appName`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_accountUUID`)               REFERENCES accounts(`accountUUID`) ON DELETE CASCADE,
                                             UNIQUE (`f_roleName`, `f_appName`, `f_accountUUID`)
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationRolesScopes` (
                                             `f_scopeId`            VARCHAR(256) NOT NULL,
                                             `f_appName`            VARCHAR(256) NOT NULL,
                                             `f_roleName`           VARCHAR(256) NOT NULL,
                                             FOREIGN KEY(`f_appName`,`f_scopeId`)       REFERENCES applicationScopes(`f_appName`,`scopeId`) ON DELETE CASCADE,
                                             FOREIGN KEY(`f_roleName`,`f_appName`)      REFERENCES applicationRoles(`roleName`,`f_appName`) ON DELETE CASCADE,
                                             UNIQUE (`f_appName`, `f_scopeId`, `f_roleName`) );
                                    )",

        R"(CREATE TABLE IF NOT EXISTS `iam`.`applicationScopeAccounts` (
                                              `f_appName`                VARCHAR(256) NOT NULL,
                                              `f_scopeId`                VARCHAR(256) NOT NULL,
                                              `f_accountUUID`            CHAR(36) NOT NULL,
                                              FOREIGN KEY(`f_appName`,`f_scopeId`)       REFERENCES applicationScopes(`f_appName`,`scopeId`) ON DELETE CASCADE,
                                              FOREIGN KEY(`f_accountUUID`, `f_appName`)  REFERENCES applicationAccounts(`f_accountUUID`, `f_appName`) ON DELETE CASCADE,
                                              UNIQUE (`f_appName`, `f_scopeId`, `f_accountUUID`)
                                                                        );
                                    )",
        R"(CREATE TABLE IF NOT EXISTS `logs`.`applicationAccess_accountLastLogin` (
                                              `f_accountUUID`            CHAR(36)  NOT NULL,
                                              `f_appName`                VARCHAR(256)  NOT NULL,
                                              `lastLogin`                DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                              PRIMARY KEY(`f_accountUUID`, `f_appName`)
                                                                         );
                                        )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountLastLogin_accountUUID ON applicationAccess_accountLastLogin (f_accountUUID);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`applicationAccess_accountSessions` (
                                              `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                              `f_accountUUID`        CHAR(36)        NOT NULL,
                                              `f_schemeId`           INTEGER         NOT NULL,
                                              `f_appName`            VARCHAR(256)    NOT NULL,
                                              `loginDateTime`        DATETIME        NOT NULL,
                                              `loginIP`              VARCHAR(45)     NOT NULL,
                                              `loginTLSCN`           VARCHAR(64)     NOT NULL,
                                              `loginUserAgent`       TEXT            NOT NULL,
                                              `loginExtraData`       VARCHAR(4096)   NOT NULL,
                                              `logoutDateTime`       DATETIME        DEFAULT NULL,
                                              `logoutReason`         INTEGER         DEFAULT NULL,
                                              `refresherTokenId`     VARCHAR(256)    DEFAULT NULL,
                                              `accessTokenId`        VARCHAR(256)    DEFAULT NULL,
                                              `accessTokenExpiration` DATETIME       DEFAULT NULL,
                                              `refreshTokenExpiration` DATETIME      DEFAULT NULL);
                                      )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_accountUUID ON applicationAccess_accountSessions (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_schemeID ON applicationAccess_accountSessions (f_schemeId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_dateTime ON applicationAccess_accountSessions (loginDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_loginIP ON applicationAccess_accountSessions (loginIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_accessTokenExpiration ON applicationAccess_accountSessions (accessTokenExpiration);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_refreshTokenExpiration ON applicationAccess_accountSessions (refreshTokenExpiration);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_logoutDateTime ON applicationAccess_accountSessions (logoutDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_logoutReason ON applicationAccess_accountSessions (logoutReason);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_applicationAccess_accountSessions_refresherTokenId ON applicationAccess_accountSessions (refresherTokenId);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`authEvents_accountCredentialValidation` (
                                              `f_accountUUID`        CHAR(36)        NOT NULL,
                                              `f_slotId`             INTEGER         NOT NULL,
                                              `logDateTime`          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                              `logIP`                VARCHAR(45)     NOT NULL,
                                              `logTLSCN`             VARCHAR(64)     NOT NULL,
                                              `logUserAgent`         TEXT            NOT NULL,
                                              `logExtraData`         VARCHAR(4096)   NOT NULL,
                                              `logStatus`            INTEGER         NOT NULL);
                                      )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_authEvents_accountCredentialValidation_accountUUID ON authEvents_accountCredentialValidation (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_authEvents_accountCredentialValidation_slotId ON authEvents_accountCredentialValidation (f_slotId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_authEvents_accountCredentialValidation_dateTime ON authEvents_accountCredentialValidation (logDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_authEvents_accountCredentialValidation_IP ON authEvents_accountCredentialValidation (logIP);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_accounts` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_accountUUID`        CHAR(36)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            NOT NULL
                                                                    );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accounts_accountUUID ON securityEvents_accounts (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accounts_dateTime ON securityEvents_accounts (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accounts_eventAction ON securityEvents_accounts (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accounts_clientIP ON securityEvents_accounts (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accounts_performedBy ON securityEvents_accounts (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_accountCredentials` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_accountUUID`        CHAR(36)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `f_slotId`             INTEGER         NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                    );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_accountUUID ON securityEvents_accountCredentials (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_slotId ON securityEvents_accountCredentials (f_slotId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_eventDateTime ON securityEvents_accountCredentials (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_eventAction ON securityEvents_accountCredentials (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_clientIP ON securityEvents_accountCredentials (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountCredentials_performedBy ON securityEvents_accountCredentials (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_authenticationSlots` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_slotId`             INTEGER         NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                    );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSlots_slotId ON securityEvents_authenticationSlots (f_slotId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSlots_eventDateTime ON securityEvents_authenticationSlots (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSlots_eventAction ON securityEvents_authenticationSlots (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSlots_clientIP ON securityEvents_authenticationSlots (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSlots_performedBy ON securityEvents_authenticationSlots (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_authenticationSchemes` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_schemeId`           INTEGER         NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSchemes_schemeId ON securityEvents_authenticationSchemes (f_schemeId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSchemes_eventDateTime ON securityEvents_authenticationSchemes (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSchemes_eventAction ON securityEvents_authenticationSchemes (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSchemes_clientIP ON securityEvents_authenticationSchemes (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_authenticationSchemes_performedBy ON securityEvents_authenticationSchemes (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_accountFields` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_fieldName`          VARCHAR(256)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountFields_fieldName ON securityEvents_accountFields (f_fieldName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountFields_eventDateTime ON securityEvents_accountFields (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountFields_eventAction ON securityEvents_accountFields (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountFields_clientIP ON securityEvents_accountFields (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_accountFields_performedBy ON securityEvents_accountFields (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_applications` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_appName`            VARCHAR(256)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applications_appName ON securityEvents_applications (f_appName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applications_eventDateTime ON securityEvents_applications (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applications_eventAction ON securityEvents_applications (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applications_clientIP ON securityEvents_applications (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applications_performedBy ON securityEvents_applications (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_applicationRole` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_appName`            VARCHAR(256)    NOT NULL,
                                             `f_roleName`           VARCHAR(256)    NOT NULL,
                                             `f_accountUUID`        CHAR(36)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_appName ON securityEvents_applicationRole (f_appName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_roleName ON securityEvents_applicationRole (f_roleName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_eventDateTime ON securityEvents_applicationRole (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_accountUUID ON securityEvents_applicationRole (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_eventAction ON securityEvents_applicationRole (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_clientIP ON securityEvents_applicationRole (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationRole_performedBy ON securityEvents_applicationRole (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_applicationActivities` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_appName`            VARCHAR(256)    NOT NULL,
                                             `f_activityName`       VARCHAR(256)    NOT NULL,
                                             `f_schemeId`           INTEGER         DEFAULT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_appName ON securityEvents_applicationActivities (f_appName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_activityName ON securityEvents_applicationActivities (f_activityName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_schemeId ON securityEvents_applicationActivities (f_schemeId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_eventDateTime ON securityEvents_applicationActivities (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_eventAction ON securityEvents_applicationActivities (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_clientIP ON securityEvents_applicationActivities (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationActivities_performedBy ON securityEvents_applicationActivities (f_performedBy);)",

        R"(CREATE TABLE IF NOT EXISTS `logs`.`securityEvents_applicationScopes` (
                                             `id`                   INTEGER         PRIMARY KEY AUTOINCREMENT,
                                             `f_appName`            VARCHAR(256)    NOT NULL,
                                             `f_scopeId`            VARCHAR(256)    NOT NULL,
                                             `f_accountUUID`        CHAR(36)    NOT NULL,
                                             `f_performedBy`        CHAR(36)    NOT NULL,
                                             `eventDateTime`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                             `eventAction`          INTEGER         NOT NULL,
                                             `eventDescription`     TEXT            NOT NULL,
                                             `clientIP`             VARCHAR(45)     NOT NULL,
                                             `clientTLSCN`          VARCHAR(64)     NOT NULL,
                                             `clientUserAgent`      TEXT            NOT NULL,
                                             `clientExtraData`      TEXT            DEFAULT NULL
                                                                        );
                                    )",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_appName ON securityEvents_applicationScopes (f_appName);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_scopeId ON securityEvents_applicationScopes (f_scopeId);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_accountUUID ON securityEvents_applicationScopes (f_accountUUID);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_eventDateTime ON securityEvents_applicationScopes (eventDateTime);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_eventAction ON securityEvents_applicationScopes (eventAction);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_clientIP ON securityEvents_applicationScopes (clientIP);)",
        R"(CREATE INDEX IF NOT EXISTS `logs`.idx_securityEvents_applicationScopes_performedBy ON securityEvents_applicationScopes (f_performedBy);)",

    };

    bool success = true;
    for (const std::string_view &sql : sqlStatements)
    {
        if (!m_sqlConnector->qExecuteEx(std::string(sql)))
        {
            LOG_APP->log0(__func__, Logs::LogLevel::CRITICAL, "Failed to execute SQL: '%s'", std::string(sql).c_str());
            success = false;
            break;
        }
    }

    // Existing development databases retain their accounts when adopting soft deletion.
    if (success && !m_sqlConnector->qSelectSingleRow(
            "SELECT name FROM pragma_table_info('accounts', 'iam') WHERE name='isDeleted';", {}, {}))
    {
        success = m_sqlConnector->qExecuteEx("ALTER TABLE iam.accounts ADD COLUMN isDeleted BOOLEAN NOT NULL DEFAULT FALSE;");
        if (!success)
        {
            LOG_APP->log0(__func__, Logs::LogLevel::CRITICAL, "Failed to add the account deletion flag");
        }
    }

    // Insert special system account with UUID 00000000-0000-4000-8000-000000000000
    if (success)
    {
        success = m_sqlConnector->qExecuteEx(
            R"(INSERT OR IGNORE INTO iam.accounts
               (`accountUUID`, `expiration`, `isAdmin`, `isEnabled`, `isBlocked`, `isAccountConfirmed`)
               VALUES ('00000000-0000-4000-8000-000000000000', '1999-12-31 23:59:59', 0, 0, 1, 0);)");
        if (!success)
        {
            LOG_APP->log0(__func__, Logs::LogLevel::CRITICAL, "Failed to insert system account with UUID '00000000-0000-4000-8000-000000000000'");
        }
    }

    if (success)
    {
        // Install once, preserving administrator changes on subsequent starts.
        const auto photo = AccountImage::defaultField();
        success = m_sqlConnector->qExecuteEx(
            "INSERT OR IGNORE INTO iam.accountDetailFieldGroups(groupName,orderPriority) "
            "SELECT :groupName, COALESCE(MAX(orderPriority),-1)+1 FROM iam.accountDetailFieldGroups "
            "HAVING NOT EXISTS (SELECT 1 FROM iam.accountDetailFields WHERE fieldName='PROFILE_IMAGE');",
            {{":groupName", MAKE_VAR(STRING, photo.groupName)}});
        if (!success)
        {
            return false;
        }
        success = m_sqlConnector->qExecuteEx(
            "INSERT OR IGNORE INTO iam.accountDetailFields "
            "(fieldName,fieldDescription,fieldType,isOptionalField,isUnique,isLoginIdentifier,jsonExtendedAttribs,orderPriority,f_groupName) "
            "VALUES ('PROFILE_IMAGE','Profile photo','IMAGE',1,0,0,:attributes,-1,:groupName);",
            {{":attributes", MAKE_VAR(STRING, DataFormat::JSON::toString(photo.extendedAttributes))}, {":groupName", MAKE_VAR(STRING, photo.groupName)}});
    }
    return success;
}

std::list<std::string> IdentityManager_DB::getSqlErrorList() const
{
    return m_sqlErrorList;
}

void IdentityManager_DB::clearSQLErrorList()
{
    m_sqlErrorList.clear();
}

void IdentityManager_DB::logSecurityEventOnAccounts(std::string_view accountUUID, SecurityEventAction eventAction, std::string_view description, std::string_view performedBy,
                                                    const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "account='%s', action='%s', desc='%s'", accountUUID.data(),
                  SecurityEventActionToString(eventAction), description.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_accounts
               (`f_accountUUID`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_accountUUID, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_accountUUID", MAKE_VAR(STRING, accountUUID)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, description)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnAccountCredentials(std::string_view accountUUID, uint32_t slotId, SecurityEventAction eventAction, std::string_view eventDescription,
                                                              std::string_view performedBy, const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "account='%s', slot=%u, action='%s', desc='%s'", accountUUID.data(), slotId,
                  SecurityEventActionToString(eventAction), eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_accountCredentials
               (`f_accountUUID`, `f_slotId`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_accountUUID, :f_slotId, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_accountUUID", MAKE_VAR(STRING, accountUUID)},
         {":f_slotId", MAKE_VAR(UINT32, slotId)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnAuthenticationSlots(uint32_t slotId, SecurityEventAction eventAction, std::string_view eventDescription, std::string_view performedBy,
                                                               const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "slot=%u, action='%s', desc='%s'", slotId, SecurityEventActionToString(eventAction),
                  eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_authenticationSlots
               (`f_slotId`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_slotId, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_slotId", MAKE_VAR(UINT32, slotId)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnAccountDetailFields(std::string_view fieldName, SecurityEventAction eventAction, std::string_view eventDescription, std::string_view performedBy,
                                                               const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "field='%s', action='%s', desc='%s'", fieldName.data(),
                  SecurityEventActionToString(eventAction), eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_accountFields
               (`f_fieldName`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_fieldName, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_fieldName", MAKE_VAR(STRING, fieldName)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnAuthenticationSchemes(uint32_t schemeId, SecurityEventAction eventAction, std::string_view eventDescription, std::string_view performedBy,
                                                                 const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "scheme=%u, action='%s', desc='%s'", schemeId, SecurityEventActionToString(eventAction),
                  eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_authenticationSchemes
               (`f_schemeId`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_schemeId, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_schemeId", MAKE_VAR(UINT32, schemeId)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnApplications(std::string_view applicationName, SecurityEventAction eventAction, std::string_view eventDescription, std::string_view performedBy,
                                                        const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "app='%s', action='%s', desc='%s'", applicationName.data(),
                  SecurityEventActionToString(eventAction), eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_applications
               (`f_appName`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_appName, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_appName", MAKE_VAR(STRING, applicationName)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnApplicationRoles(std::string_view applicationName, std::string_view roleName, std::string_view accountUUID, SecurityEventAction eventAction,
                                                            std::string_view eventDescription, std::string_view performedBy, const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "app='%s', role='%s', account='%s', action='%s', desc='%s'", applicationName.data(),
                  roleName.data(), accountUUID.data(), SecurityEventActionToString(eventAction), eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_applicationRole
               (`f_appName`, `f_roleName`, `f_accountUUID`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_appName, :f_roleName, :f_accountUUID, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_appName", MAKE_VAR(STRING, applicationName)},
         {":f_roleName", MAKE_VAR(STRING, roleName)},
         {":f_accountUUID", MAKE_VAR(STRING, accountUUID)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventApplicationScopes(std::string_view applicationName, std::string_view scopeName, std::string_view accountUUID, SecurityEventAction eventAction,
                                                           std::string_view eventDescription, std::string_view performedBy, const ClientDetails &clientDetails)
{
    LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "app='%s', scope='%s', account='%s', action='%s', desc='%s'", applicationName.data(),
                  scopeName.data(), accountUUID.data(), SecurityEventActionToString(eventAction), eventDescription.data());

    m_sqlConnector->qExecuteEx(
        R"(INSERT INTO logs.securityEvents_applicationScopes
               (`f_appName`, `f_scopeId`, `f_accountUUID`, `f_performedBy`, `eventAction`, `eventDescription`,
                `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)
              VALUES (:f_appName, :f_scopeId, :f_accountUUID, :f_performedBy, :eventAction, :eventDescription,
                      :clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);)",
        {{":f_appName", MAKE_VAR(STRING, applicationName)},
         {":f_scopeId", MAKE_VAR(STRING, scopeName)},
         {":f_accountUUID", MAKE_VAR(STRING, accountUUID)},
         {":f_performedBy", MAKE_VAR(STRING, performedBy)},
         {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
         {":eventDescription", MAKE_VAR(STRING, eventDescription)},
         {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
         {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
         {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
         {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}

void IdentityManager_DB::logSecurityEventOnApplicationActivities(std::string_view applicationName, std::string_view activityName, std::optional<uint32_t> schemeId, SecurityEventAction eventAction,
                                                                 std::string_view eventDescription, std::string_view performedBy, const ClientDetails &clientDetails)
{
    if (schemeId.has_value())
    {
        LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "app='%s', activity='%s', scheme=%u, action='%s', desc='%s'", applicationName.data(),
                      activityName.data(), schemeId.value(), SecurityEventActionToString(eventAction), eventDescription.data());
    }
    else
    {
        LOG_APP->log2(__func__, performedBy, clientDetails.ipAddress, SecurityEventActionToLogLevel(eventAction), "app='%s', activity='%s', scheme=null, action='%s', desc='%s'",
                      applicationName.data(), activityName.data(), SecurityEventActionToString(eventAction), eventDescription.data());
    }

    std::string sql = std::string("INSERT INTO logs.securityEvents_applicationActivities "
                                  "(`f_appName`, `f_activityName`, `f_schemeId`, `f_performedBy`, `eventAction`, `eventDescription`, `clientIP`, `clientTLSCN`, `clientUserAgent`, `clientExtraData`)"
                                  " VALUES (:f_appName, :f_activityName, ")
                      + (schemeId.has_value() ? ":f_schemeId" : "null") + ", :f_performedBy, :eventAction, :eventDescription,:clientIP, :clientTLSCN, :clientUserAgent, :clientExtraData);";

    m_sqlConnector->qExecuteEx(sql, {{":f_appName", MAKE_VAR(STRING, applicationName)},
                                     {":f_activityName", MAKE_VAR(STRING, activityName)},
                                     {":f_schemeId", MAKE_VAR(UINT32, schemeId.has_value() ? schemeId.value() : 0)},
                                     {":f_performedBy", MAKE_VAR(STRING, performedBy)},
                                     {":eventAction", MAKE_VAR(INT32, static_cast<int>(eventAction))},
                                     {":eventDescription", MAKE_VAR(STRING, eventDescription)},
                                     {":clientIP", MAKE_VAR(STRING, clientDetails.ipAddress)},
                                     {":clientTLSCN", MAKE_VAR(STRING, clientDetails.tlsCommonName)},
                                     {":clientUserAgent", MAKE_VAR(STRING, clientDetails.userAgent)},
                                     {":clientExtraData", MAKE_VAR(STRING, clientDetails.extraData)}});
}
