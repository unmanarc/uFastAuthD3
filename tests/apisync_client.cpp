#include <uFastAuthD3/APISync/apisync.h>
#include <uFastAuthD3/ConfigBuilder/DataFormat_JWT/config_builder.h>
#include <Mantids30/ConfigBuilder/DataFormat_JWT/config_builder.h>
#include <boost/property_tree/ptree.hpp>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <limits>
#include <Mantids30/Core/Helpers/encoders.h>
#include <stdexcept>

namespace Sync = uFastAuthD3::APISync;

/** @brief Keep regression assertions enabled in all build types. */
static void require(bool condition, const char *message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

/** @brief Write binary image fixtures and fail explicitly on fixture setup errors. */
static void writeImage(const std::filesystem::path &path, const std::string &bytes)
{
    std::ofstream output(path, std::ios::binary);
    require(static_cast<bool>(output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()))), "Cannot write image fixture");
}

/** @brief Check both public loaders, exact size limits, format mismatches and recoverable file failures. */
static void testImageLoaders(Mantids30::Runtime::Logs::AppLog &log, const std::filesystem::path &directory)
{
    using Encoders = Mantids30::Core::Helpers::Encoders;
    const std::string png = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGNkYPjPwMDAxMDAwMDAAAALHwEDmIWXfgAAAABJRU5ErkJggg==";
    const std::string jpg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAACAAIDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDxyiiiv3E8w//Z";
    // Nonstandard extensions ensure content determines the accepted MIME type.
    const auto pngPath = (directory / "png.data").string();
    const auto jpgPath = (directory / "jpg.data").string();
    const auto emptyPath = (directory / "empty.data").string();
    const auto invalidPath = (directory / "invalid.data").string();
    const auto missingPath = (directory / "missing.data").string();
    const auto pngBytes = Encoders::decodeFromBase64(png);
    const auto jpgBytes = Encoders::decodeFromBase64(jpg);
    writeImage(pngPath, pngBytes);
    writeImage(jpgPath, jpgBytes);
    writeImage(emptyPath, "");
    writeImage(invalidPath, "not an image");
    const auto loadedPNG = Sync::loadPNG(&log, pngPath, pngBytes.size());
    const auto loadedJPG = Sync::loadJPG(&log, jpgPath, jpgBytes.size());
    require(loadedPNG && *loadedPNG == "data:image/png;base64," + png, "PNG bytes or MIME type changed");
    require(loadedJPG && *loadedJPG == "data:image/jpeg;base64," + jpg, "JPEG bytes or MIME type changed");
    require(Sync::loadPNG(&log, pngPath, std::numeric_limits<std::size_t>::max()) == loadedPNG, "Large PNG size limit rejected");
    require(Sync::loadJPG(&log, jpgPath, std::numeric_limits<std::size_t>::max()) == loadedJPG, "Large JPEG size limit rejected");
    require(!Sync::loadPNG(&log, pngPath, pngBytes.size() - 1), "Oversized PNG accepted");
    require(!Sync::loadJPG(&log, jpgPath, jpgBytes.size() - 1), "Oversized JPEG accepted");
    require(!Sync::loadPNG(&log, pngPath, 0), "Zero PNG size limit accepted");
    require(!Sync::loadJPG(&log, jpgPath, 0), "Zero JPEG size limit accepted");
    require(!Sync::loadPNG(&log, jpgPath, 256 * 1024), "JPEG accepted as PNG");
    require(!Sync::loadJPG(&log, pngPath, 256 * 1024), "PNG accepted as JPEG");
    for (const auto &path : {missingPath, emptyPath, invalidPath})
    {
        require(!Sync::loadPNG(&log, path, 256 * 1024), "Invalid PNG file accepted");
        require(!Sync::loadJPG(&log, path, 256 * 1024), "Invalid JPEG file accepted");
    }
    // Valid headers alone must not allow truncated containers through either loader.
    writeImage(pngPath, pngBytes.substr(0, 24));
    writeImage(jpgPath, jpgBytes.substr(0, 24));
    require(!Sync::loadPNG(&log, pngPath, 256 * 1024), "Truncated PNG accepted");
    require(!Sync::loadJPG(&log, jpgPath, 256 * 1024), "Truncated JPEG accepted");
}

/** @brief Exercise the installed public API against an isolated HTTP fixture. */
int main(int argc, char **argv)
{
    try
    {
        require(argc == 3, "Expected fixture port and local key path");
        Mantids30::Runtime::Logs::AppLog log;
        testImageLoaders(log, std::filesystem::path(argv[2]).parent_path());
        boost::property_tree::ptree config;
        config.put("APISyncHost", "127.0.0.1");
        config.put("APISyncPort", argv[1]);
        config.put("UseTLS", false);
        config.put("TLS.UsePrivateCA", true);
        config.put("TLS.PrivateCAPath", "/fixture/ca.pem");
        Sync::APISyncParameters parameters;
        parameters.loadFromInfoTree(config);
        require(parameters.privateCAPath == "/fixture/ca.pem", "Nested private CA path was ignored");
        boost::property_tree::ptree remoteConfig;
        remoteConfig.put("JWT.UseAPISync", true);
        const std::string app = "Fixture & app/+";
        const std::string key = "fixture-secret";
        const std::map<std::string, std::string> vars{{"APP", app}, {"APIKEY", key}};
        using Overlay = uFastAuthD3::ConfigBuilder::DataFormat_JWT::Builder;
        using JWT = Mantids30::DataFormat::JWT;
        boost::property_tree::ptree localConfig;
        localConfig.put("Tokens.Algorithm", "HS256");
        localConfig.put("Tokens.CreateIfNotPresent", false);
        localConfig.put("Tokens.HMACSecretFile", argv[2]);
        localConfig.add_child("APISync", config);
        // Default and explicit local modes must use local keys even with an APISync block present.
        auto localSigner = Overlay::createJWTSigner(&log, localConfig, "Tokens");
        auto localValidator = Overlay::createJWTValidator(&log, localConfig, "Tokens");
        require(localSigner && localValidator, "Default local configuration failed");
        JWT::Token token;
        const auto signedToken = localSigner->signFromToken(token);
        require(localValidator->verify(signedToken), "Local validator rejected local signature");
        localConfig.put("Tokens.UseAPISync", false);
        auto explicitLocal = Overlay::createJWTValidator(&log, localConfig, "Tokens");
        require(explicitLocal && explicitLocal->verify(signedToken), "Explicit local mode failed");
        auto explicitKey = Overlay::createJWTValidator(&log, "HS256", "fixture-local-secret");
        require(explicitKey && explicitKey->verify(signedToken), "Explicit-key overload failed");
        require(!Overlay::createJWTValidator(&log, remoteConfig, "JWT", vars), "Missing APISync block accepted");
        remoteConfig.add_child("APISync", boost::property_tree::ptree{});
        require(!Overlay::createJWTValidator(&log, remoteConfig, "JWT", vars), "Missing APISync host accepted");
        localConfig.put("Tokens.UseAPISync", true);
        // Only the overlay interprets this setting; the core builder remains local-only.
        using LocalBuilder = Mantids30::ConfigBuilder::DataFormat_JWT::Builder;
        auto coreValidator = LocalBuilder::createJWTValidator(&log, localConfig, "Tokens");
        require(coreValidator && coreValidator->verify(signedToken), "Core builder interpreted the overlay selector");
        auto remoteValidator = Overlay::createJWTValidator(&log, localConfig, "Tokens", vars);
        require(remoteValidator != nullptr, "Remote overlay configuration failed");
        JWT remoteSigner(JWT::Algorithm::HS256);
        remoteSigner.setSharedSecret("fixture-validation-secret");
        require(remoteValidator->verify(remoteSigner.signFromToken(token)), "Remote validator rejected remote signature");
        require(!remoteValidator->verify(signedToken), "Remote mode used local key");
        require(!Overlay::createJWTSigner(&log, localConfig, "Tokens", vars), "Overlay created remote signer");
        require(!Overlay::createJWTValidator(&log, localConfig, "Tokens", {{"APP", app}, {"APIKEY", "wrong"}}), "Remote rejection fell back to valid local key");
        require(!Overlay::createJWTValidator(&log, localConfig, "Tokens", {{"APP", app}}), "Remote overlay accepted missing credentials");
        const boost::json::object images{{"icon", "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/6S8AAAAASUVORK5CYII="}, {"logo", nullptr}};
        require(Sync::updateApplicationBranding(&log, &parameters, app, key, images).is_object(), "Branding request failed");
        require(Sync::updateApplicationBranding(&log, &parameters, app, key, {}).is_object(), "Empty branding patch failed");
        require(Sync::updateApplicationBranding(&log, &parameters, app, key, {{"logo", nullptr}}).is_object(), "Logo-only patch failed");
        require(Sync::updateAccessControlContext(&log, &parameters, app, key,
            boost::json::array{}, boost::json::array{}, boost::json::array{}).is_object(), "Access synchronization failed");
        require(Sync::getApplicationJWTConfig(&log, &parameters, app, key).is_object(), "JWT configuration failed");
        require(Sync::getApplicationJWTValidationKey(&log, &parameters, app, key).is_string(), "JWT key failed");
        require(Sync::getApplicationJWTConfig(&log, &parameters, vars).has_value(), "Credential-map configuration failed");
        require(Sync::getApplicationJWTValidationKey(&log, &parameters, vars).has_value(), "Credential-map key failed");
        require(Sync::createJWTValidator(&log, &parameters, vars) != nullptr, "Remote JWT validator failed");
        require(!Sync::getApplicationJWTConfig(&log, &parameters, {{"APP", app}}), "Missing API key accepted");
        require(!Sync::getApplicationJWTValidationKey(&log, &parameters, {{"APIKEY", key}}), "Missing app accepted");
        require(Sync::updateApplicationBranding(&log, &parameters, app, "wrong", images).is_null(), "HTTP rejection reported success");
        require(Sync::performAPISynchronizationRequest(&log, &parameters, "invalid", boost::json::array{}, app, key).is_null(), "Non-object payload accepted");
        require(Sync::performAPISynchronizationRequest(&log, &parameters, "invalidResponse", {}, app, key).is_null(), "Malformed response accepted");
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
