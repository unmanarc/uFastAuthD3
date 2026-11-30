#include "accountimage.h"

#include <Mantids30/Core/Helpers/encoders.h>
#include <Mantids30/Core/Memory/images.h>
#include <algorithm>

using namespace Mantids30::DataFormat;
using Mantids30::Core::Helpers::Encoders;
using Mantids30::Core::Memory::Images;

namespace
{
constexpr size_t MAX_BYTES = 2 * 1024 * 1024;
constexpr int MAX_DIMENSION = 4096;

/** @brief Read only positive integer limits, with an absolute resource ceiling. */
int limit(const boost::json::value &policy, const char *name, int ceiling)
{
    const auto &value = JSON::MEMBER_OR_NULL(policy, name);
    if ((!value.is_int64() && !value.is_uint64()) || JSON::ASINT64_D(value, 0) < 1 || JSON::ASINT64_D(value, 0) > ceiling)
    {
        return 0;
    }
    return static_cast<int>(JSON::ASINT64_D(value, 0));
}
}

AccountDetailField AccountImage::defaultField()
{
    AccountDetailField field;
    field.description = "Profile photo";
    field.groupName = "Personal Information";
    field.fieldType = "IMAGE";
    field.extendedAttributes = boost::json::object{
        {"security", boost::json::object{{"canUserEdit", true}, {"canUserView", true}}},
        {"visibility", boost::json::object{{"includeInToken", false}, {"includeInAPISync", false}}},
        {"image", boost::json::object{{"maxBytes", MAX_BYTES}, {"maxWidth", MAX_DIMENSION}, {"maxHeight", MAX_DIMENSION},
            {"mimeTypes", boost::json::array{"image/jpeg", "image/png", "image/gif"}}}}};
    return field;
}

bool AccountImage::validDefinition(const AccountDetailField &field)
{
    if (field.fieldType != "IMAGE")
    {
        return true;
    }
    const auto &policy = JSON::MEMBER_OR_NULL(field.extendedAttributes, "image");
    const auto &types = JSON::MEMBER_OR_NULL(policy, "mimeTypes");
    return !field.isLoginIdentifier && !field.isUnique && policy.is_object()
        && limit(policy, "maxBytes", MAX_BYTES) && limit(policy, "maxWidth", MAX_DIMENSION)
        && limit(policy, "maxHeight", MAX_DIMENSION)
        && types.is_array() && !types.as_array().empty()
        && std::all_of(types.as_array().begin(), types.as_array().end(), [](const auto &type) {
            return type == "image/png" || type == "image/jpeg" || type == "image/gif";
        });
}

bool AccountImage::validate(std::string_view value, const boost::json::value &attributes)
{
    if (value.empty())
    {
        return true; // An empty field removes the photo.
    }
    const auto &policy = JSON::MEMBER_OR_NULL(attributes, "image");
    const int maxBytes = limit(policy, "maxBytes", MAX_BYTES);
    const int maxWidth = limit(policy, "maxWidth", MAX_DIMENSION);
    const int maxHeight = limit(policy, "maxHeight", MAX_DIMENSION);
    if (!maxBytes || !maxWidth || !maxHeight || value.size() > 32 + 4 * ((static_cast<size_t>(maxBytes) + 2) / 3))
    {
        return false;
    }
    const auto separator = value.find(";base64,");
    if (value.substr(0, 5) != "data:" || separator == std::string_view::npos)
    {
        return false;
    }
    const auto mime = value.substr(5, separator - 5);
    const auto &types = JSON::MEMBER_OR_NULL(policy, "mimeTypes");
    if ((mime != "image/png" && mime != "image/jpeg" && mime != "image/gif")
        || !types.is_array() || std::none_of(types.as_array().begin(), types.as_array().end(),
            [mime](const auto &type) { return type.is_string() && std::string_view(type.as_string()) == mime; }))
    {
        return false;
    }
    const auto encoded = value.substr(separator + 8);
    const auto bytes = Encoders::decodeFromBase64(encoded);
    if (bytes.empty() || bytes.size() > static_cast<size_t>(maxBytes) || Encoders::encodeToBase64(bytes) != encoded)
    {
        return false;
    }
    // Generic binary inspection belongs to Core::Memory; account policy and data URLs stay here.
    const Images::Limits limits{static_cast<size_t>(maxBytes), static_cast<uint32_t>(maxWidth), static_cast<uint32_t>(maxHeight)};
    const auto info = Images::inspect(bytes, limits);
    return info && info->mimeType == mime;
}
