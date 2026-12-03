#pragma once

#include <Mantids30/DataFormat/JSON/json_detail.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <boost/json/value.hpp>
#include <ctime>
#include <optional>
#include <limits>
#include <set>
#include <string>

enum class AccountDetailsToShow : uint8_t
{
    ALL,
    SEARCH,
    COLUMNVIEW,
    APISYNC,
    TOKEN,
    IDENTITY // Text-only identity presentation, including authenticated login display names.
};

/** @brief Named account field section with an independently configurable display order. */
struct AccountDetailFieldGroup
{
    std::string groupName;
    int orderPriority = 0;
    int fieldCount = 0;

    /** @brief Serialize the persisted group name and display order. */
    [[nodiscard]] boost::json::object toJSON() const
    {
        return {{"groupName", groupName}, {"orderPriority", orderPriority}, {"fieldCount", fieldCount}};
    }
};

struct AccountDetailFieldValue
{
    std::string name;
    std::string description;
    std::string fieldType;
    std::string fieldRegexpValidator;
    std::optional<std::string> value;
    boost::json::value extendedAttribs;
    int orderPriority = 0;
    std::string groupName;
    int groupOrderPriority = std::numeric_limits<int>::max();

    [[nodiscard]] boost::json::object toJSON() const
    {
        boost::json::value fieldValue = value.has_value() ? boost::json::value(value.value()) : boost::json::value{};
        return boost::json::object{
            {"extendedAttribs",   extendedAttribs},
            {"name",              name},
            {"description",       description},
            {"type",              fieldType},
            {"regexpValidator",   fieldRegexpValidator},
            {"orderPriority",     orderPriority},
            {"groupName",         groupName},
            {"groupOrderPriority", groupOrderPriority},
            {"value",             fieldValue},
        };
    }


    [[nodiscard]] boost::json::object tokenInfoToJSON() const
    {
        boost::json::value fieldValue = value.has_value() ? boost::json::value(value.value()) : boost::json::value{};
        return boost::json::object{
                                   {"value",             fieldValue}
                                   };
    }

    /** @brief Load field data, preserving the distinction between null and an empty string. */
    void fromJSON(const boost::json::value &json)
    {
        name = Mantids30::DataFormat::JSON::ASSTRING(json, "name", "");
        description = Mantids30::DataFormat::JSON::ASSTRING(json, "description", "");
        fieldType = Mantids30::DataFormat::JSON::ASSTRING(json, "type", "");
        fieldRegexpValidator = Mantids30::DataFormat::JSON::ASSTRING(json, "regexpValidator", "");
        extendedAttribs = Mantids30::DataFormat::JSON::MEMBER_OR_NULL(json, "extendedAttribs");
        orderPriority = Mantids30::DataFormat::JSON::ASINT(json, "orderPriority", 0);
        groupName = Mantids30::DataFormat::JSON::ASSTRING(json, "groupName", "");
        groupOrderPriority = Mantids30::DataFormat::JSON::ASINT(json, "groupOrderPriority", std::numeric_limits<int>::max());

        const auto &fieldValue = Mantids30::DataFormat::JSON::MEMBER_OR_NULL(json, "value");
        // Read the member itself and clear any previous value when it is absent or null.
        value.reset();
        if (fieldValue.is_string())
        {
            value = Mantids30::DataFormat::JSON::ASSTRING_D(fieldValue);
        }
    }
};

struct AccountDetailField
{
    std::string description;
    std::string fieldType = "TEXTLINE";
    bool isOptionalField = true;
    bool isUnique = false;
    bool isLoginIdentifier = false;
    int orderPriority = 0;
    std::string groupName;
    int groupOrderPriority = std::numeric_limits<int>::max();
    boost::json::value extendedAttributes;

    [[nodiscard]] std::string_view getRegexpValidatorText() const { return Mantids30::DataFormat::JSON::ASSTRING( Mantids30::DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes,"behavior"), "regexpValidator", ""); }

    /** @brief Require a nonempty login identifier that fully matches this field's validator; invalid patterns fail closed. */
    [[nodiscard]] bool acceptsLoginIdentifier(std::string_view value) const;

    [[nodiscard]] bool canUserEdit() const { return Mantids30::DataFormat::JSON::ASBOOL(Mantids30::DataFormat::JSON::MEMBER_OR_NULL(extendedAttributes,"security"), "canUserEdit", false); }

    [[nodiscard]] boost::json::object toJSON() const
    {
        return boost::json::object{
            {"orderPriority",      orderPriority},
            {"groupName",          groupName},
            {"groupOrderPriority", groupOrderPriority},
            {"description",        description},
            {"fieldType",          fieldType},
            {"isOptionalField",    isOptionalField},
            {"isUnique",           isUnique},
            {"isLoginIdentifier",  isLoginIdentifier},
            {"extendedAttributes", extendedAttributes},
        };
    }

    void fromJSON(const boost::json::value &r)
    {
        orderPriority = Mantids30::DataFormat::JSON::ASINT(r, "orderPriority", 0);
        groupName = Mantids30::DataFormat::JSON::ASSTRING(r, "groupName", "");
        groupOrderPriority = Mantids30::DataFormat::JSON::ASINT(r, "groupOrderPriority", std::numeric_limits<int>::max());
        description = Mantids30::DataFormat::JSON::ASSTRING(r, "description", "");
        fieldType = Mantids30::DataFormat::JSON::ASSTRING(r, "fieldType", "TEXTLINE");
        isOptionalField = Mantids30::DataFormat::JSON::ASBOOL(r, "isOptionalField", true);
        isUnique = Mantids30::DataFormat::JSON::ASBOOL(r, "isUnique", false);
        isLoginIdentifier = Mantids30::DataFormat::JSON::ASBOOL(r, "isLoginIdentifier", false);
        extendedAttributes = Mantids30::DataFormat::JSON::MEMBER_OR_NULL(r, "extendedAttributes");
    }
};

struct UpdateAccountDetailFieldValuesResult
{
    enum class Status : uint8_t
    {
        SUCCESS = 0,                        // All fields updated successfully.
        DUPLICATE_LOGIN_IDENTIFIER = 1,     // One or more login-identifier values conflict with another account.
        DUPLICATE_UNIQUE_FIELD = 2,         // One or more login-identifier values conflict with another account.
        INVALID_FIELD = 3,                  // One or more field names do not exist.
        PERMISSION_DENIED = 4,              // User lacks permission to edit one or more fields.
        REGEX_VALIDATION_FAILED = 5,        // One or more values failed regex validation.
        DB_ERROR = 6,                       // Database error occurred.
        IMAGE_VALIDATION_FAILED = 7         // Invalid raster data or image policy violation.
    };

    Status status = Status::SUCCESS;
    std::set<std::string> duplicateFields;      // Field names whose login-identifier values already exist in another account.
    std::set<std::string> uniqueInvalidFields;  // Field names whose unique values conflict.
    std::set<std::string> regexInvalidFields;   // Field names that failed regex validation.
};

struct CreateAccountResult
{
    bool success = false;                            // true if account creation succeeded.
    std::string accountUUID;                         // The created account UUID (empty if failed).
    UpdateAccountDetailFieldValuesResult detailResult; // Result of setting account detail field values.
};

struct AccountFlags
{
    AccountFlags(bool enabled, bool confirmed, bool admin, bool blocked)
    {
        this->enabled = enabled;
        this->confirmed = confirmed;
        this->admin = admin;
        this->blocked = blocked;
    }
    AccountFlags() = default;

    [[nodiscard]] boost::json::object toJSON() const
    {
        return boost::json::object{
            {"enabled",   enabled},
            {"confirmed", confirmed},
            {"admin",     admin},
            {"blocked",   blocked},
        };
    }

    void fromJSON(const boost::json::value &r)
    {
        enabled = Mantids30::DataFormat::JSON::ASBOOL(r, "enabled", false);
        confirmed = Mantids30::DataFormat::JSON::ASBOOL(r, "confirmed", false);
        admin = Mantids30::DataFormat::JSON::ASBOOL(r, "admin", false);
        blocked = Mantids30::DataFormat::JSON::ASBOOL(r, "blocked", false);
    }

    bool blocked = false;
    bool enabled = false;
    bool confirmed = false;
    bool admin = false;
};
struct AccountDetails
{
    AccountDetails() = default;

    std::map<std::string, AccountDetailFieldValue> fields;
    std::string accountUUID, creator;
    AccountFlags accountFlags;
    time_t expirationDate = 0, creationDate = 0;
    bool expired = true;

    [[nodiscard]] boost::json::object fullInfoToJSON() const
    {
        boost::json::object fieldsObj;
        for (const auto &i : fields)
        {
            fieldsObj[i.first] = i.second.toJSON();
        }
        return boost::json::object{
            {"fields",         fieldsObj},
            {"accountUUID",    accountUUID},
            {"creator",        creator},
            {"accountFlags",   accountFlags.toJSON()},
            {"expirationDate", expirationDate},
            {"creationDate",   creationDate},
        };
    }

    [[nodiscard]] boost::json::object tokenInfoToJSON() const
    {
        boost::json::object fieldsObj;
        for (const auto &i : fields)
        {
            fieldsObj[i.first] = i.second.tokenInfoToJSON();
        }
        return boost::json::object{
                                   {"fields",         fieldsObj},
                                   {"expirationDate", expirationDate},
                                   {"creationDate",   creationDate},
                                   };
    }

    void fromJSON(const boost::json::value &r)
    {
        // Deserialize 'fields' map
        const boost::json::value &fieldsJson = Mantids30::DataFormat::JSON::MEMBER_OR_NULL(r, "fields");
        if (fieldsJson.is_object())
        {
            for (const auto &kv : fieldsJson.as_object())
            {
                AccountDetailFieldValue field;
                field.fromJSON(kv.value());
                fields[std::string(kv.key())] = field;
            }
        }

        accountUUID = std::string(Mantids30::DataFormat::JSON::ASSTRING(r, "accountUUID", ""));
        creator = std::string(Mantids30::DataFormat::JSON::ASSTRING(r, "creator", ""));
        accountFlags.fromJSON(Mantids30::DataFormat::JSON::MEMBER_OR_NULL(r, "accountFlags"));
        expirationDate = Mantids30::DataFormat::JSON::ASINT64(r, "expirationDate", 0);
        expired = std::time(nullptr) > expirationDate;
    }
};
