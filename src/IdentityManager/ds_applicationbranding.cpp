#include "ds_applicationbranding.h"
#include "defs.h"
#include "iam_default_icons.h"

#include <Mantids30/Core/Helpers/encoders.h>

using Mantids30::Core::Helpers::Encoders;

std::optional<std::string> ApplicationBranding::defaultIcon(std::string_view appName)
{
    if (appName == IAM_USRPORTAL_APPNAME)
    {
        return IAMDefaultIcons::USER;
    }
    if (appName == IAM_ADMPORTAL_APPNAME)
    {
        return IAMDefaultIcons::ADMIN;
    }
    if (appName == IAM_LOGINPORTAL_APPNAME)
    {
        return IAMDefaultIcons::LOGIN;
    }
    return std::nullopt;
}

std::string_view ApplicationBranding::imageMimeType(std::string_view bytes)
{
    if (bytes.size() >= 24 && bytes.substr(0, 8) == std::string_view("\x89PNG\r\n\x1a\n", 8) && bytes.substr(12, 4) == "IHDR")
    {
        return "image/png";
    }
    if (bytes.size() >= 4 && bytes.substr(0, 3) == std::string_view("\xff\xd8\xff", 3) && bytes.substr(bytes.size() - 2) == std::string_view("\xff\xd9", 2))
    {
        return "image/jpeg";
    }
    if (bytes.size() >= 16 && bytes.substr(0, 4) == "RIFF" && bytes.substr(8, 4) == "WEBP"
        && (bytes.substr(12, 4) == "VP8 " || bytes.substr(12, 4) == "VP8L" || bytes.substr(12, 4) == "VP8X"))
    {
        return "image/webp";
    }
    return {};
}

std::string ApplicationBranding::imageDataURL(std::string_view bytes)
{
    const auto mime = imageMimeType(bytes);
    if (mime.empty())
    {
        return {};
    }
    return "data:" + std::string(mime) + ";base64," + Encoders::encodeToBase64(bytes);
}

std::optional<AppError> ApplicationBranding::fromJSON(const boost::json::value &root)
{
    icon.reset();
    logo.reset();
    if (!root.is_object())
    {
        return AppError{400, "invalid_branding", "Branding must be an object containing icon and/or logo."};
    }

    for (const auto &field : root.as_object())
    {
        if (field.key() != "icon" && field.key() != "logo")
        {
            return AppError{400, "invalid_branding", "Unknown branding field."};
        }
        auto &image = field.key() == "icon" ? icon : logo;
        if (field.value().is_null())
        {
            image = "";
            continue;
        }
        if (!field.value().is_string())
        {
            return AppError{400, "invalid_branding", "Images must be base64 data URLs or null."};
        }
        const std::string_view url = field.value().as_string();
        const size_t limit = field.key() == "icon" ? MAX_ICON_BYTES : MAX_LOGO_BYTES;
        // Bound allocation before decoding and require canonical base64 (no whitespace or extra data).
        if (url.size() > 32 + 4 * ((limit + 2) / 3))
        {
            return AppError{400, "invalid_branding", "Icon exceeds 64 KiB or logo exceeds 256 KiB."};
        }
        const auto separator = url.find(";base64,");
        if (url.substr(0, 5) != "data:" || separator == std::string_view::npos)
        {
            return AppError{400, "invalid_branding", "Images must be PNG, JPEG or WebP base64 data URLs."};
        }
        const auto base64 = url.substr(separator + 8);
        const auto bytes = Encoders::decodeFromBase64(base64);
        const auto mime = imageMimeType(bytes);
        if (bytes.size() > limit || mime.empty() || url.substr(5, separator - 5) != mime || Encoders::encodeToBase64(bytes) != base64)
        {
            return AppError{400, "invalid_branding", "Invalid image data, MIME type or image size."};
        }
        image = std::string(url);
    }
    return std::nullopt;
}

boost::json::object ApplicationBranding::toJSON() const
{
    return {{"icon", icon && !icon->empty() ? boost::json::value(*icon) : boost::json::value(nullptr)},
            {"logo", logo && !logo->empty() ? boost::json::value(*logo) : boost::json::value(nullptr)}};
}
