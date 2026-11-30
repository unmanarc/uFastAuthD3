#pragma once

#include "ds_application.h"
#include <optional>
#include <string>
#include <string_view>

/** @brief Application image patch: absent preserves an image; an empty value removes it. */
struct ApplicationBranding
{
    static constexpr size_t MAX_ICON_BYTES = 64 * 1024;
    static constexpr size_t MAX_LOGO_BYTES = 256 * 1024;

    std::optional<std::string> icon;
    std::optional<std::string> logo;

    /** @brief Parse nullable data URLs, rejecting unsupported types and oversized images. */
    std::optional<AppError> fromJSON(const boost::json::value &root);

    /** @brief Serialize complete public branding, representing missing images as JSON null. */
    [[nodiscard]] boost::json::object toJSON() const;

    /** @brief Identify supported raster image signatures without trusting filenames or MIME claims. */
    [[nodiscard]] static std::string_view imageMimeType(std::string_view bytes);

    /** @brief Convert stored binary image bytes to a public base64 data URL. */
    [[nodiscard]] static std::string imageDataURL(std::string_view bytes);

    /** @brief Return the built-in USR, ADM or Login Portal icon, or no default for other applications. */
    [[nodiscard]] static std::optional<std::string> defaultIcon(std::string_view appName);
};
