#pragma once

#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Runtime/Logs/applog.h>
#include <boost/property_tree/ptree.hpp>
#include <cstdint>
#include <cstddef>
#include <string>
#include <optional>
#include <map>
#include <memory>
#include <Mantids30/DataFormat/JWT/jwt.h>

namespace uFastAuthD3::APISync {

/**
 * @brief Structure to hold API synchronization parameters.
 *
 * This structure encapsulates configuration settings required for synchronizing
 * with an external API server, including host, port, TLS options, and certificate
 * validation settings.
 */
struct APISyncParameters
{
    /**
     * @brief Loads API synchronization parameters from a property tree.
     *
     * Parses the provided `boost::property_tree::ptree` object to extract
     * configuration values for API synchronization. If any required fields are
     * missing, default values are used.
     *
     * @param ptr The property tree containing configuration data.
     */
    void loadFromInfoTree(const boost::property_tree::ptree &ptr);

    std::string apiSyncHost;     ///< Hostname or IP address of the API sync server.
    uint16_t apiSyncPort = 7081; ///< Port number for the API sync service (default: 7081).
    bool checkTLSPeer = true;    ///< Whether to validate TLS peer certificate.
    bool usePrivateCA = false;   ///< Whether to use a custom CA certificate.
    bool useTLS = true;          ///< Whether to use TLS encryption.
    std::string privateCAPath;   ///< Path to the private CA certificate file (if applicable).
};

/**
 * @brief Performs an API synchronization request.
 *
 * Sends a JSON-based request to the configured API endpoint for synchronization
 * purposes.
 *
 * @param log Application log instance for logging messages.
 * @param proxyParameters Configuration parameters for API sync.
 * @param functionName Name of the function to call on the remote API.
 * @param jsonRequest JSON payload to send in the request.
 * @param appName Name of the application making the request.
 * @param apiKey Authentication key used for authorization.
 * @return Server JSON on success; null on transport or HTTP failure.
 */
boost::json::value performAPISynchronizationRequest(Mantids30::Runtime::Logs::AppLog *log, APISyncParameters *proxyParameters, const std::string &functionName, const boost::json::value &jsonRequest, const std::string &appName,
                                      const std::string &apiKey);

/**
 * @brief Retrieves the JWT validation key for an application.
 *
 * Fetches the public key used to verify JWT tokens issued by the API for
 * the specified application.
 *
 * @param log Application log instance for logging messages.
 * @param proxyParameters Configuration parameters for API sync.
 * @param appName Name of the application.
 * @param apiKey Authentication key used for authorization.
 * @return JSON string containing the validation key, or null on failure.
 */
boost::json::value getApplicationJWTValidationKey(Mantids30::Runtime::Logs::AppLog *log, APISyncParameters *proxyParameters, const std::string &appName, const std::string &apiKey);

/**
 * @brief Retrieves the JWT configuration for an application.
 *
 * Fetches the JWT-related configuration settings (e.g., issuer, audience, etc.)
 * for the specified application.
 *
 * @param log Application log instance for logging messages.
 * @param proxyParameters Configuration parameters for API sync.
 * @param appName Name of the application.
 * @param apiKey Authentication key used for authorization.
 * @return JSON object containing the JWT configuration.
 */
boost::json::value getApplicationJWTConfig(Mantids30::Runtime::Logs::AppLog *log, APISyncParameters *proxyParameters, const std::string &appName, const std::string &apiKey);

/**
 * @brief Updates or sets Scopes, Roles and Activities for an application.
 *
 * Sends a request to update the scopes, roles, and activities associated with
 * the given application.
 *
 * @param log Application log instance for logging messages.
 * @param proxyParameters Configuration parameters for API sync.
 * @param appName Name of the application.
 * @param apiKey Authentication key used for authorization.
 * @param scopes JSON array of scopes used by the application.
 * @param roles JSON array of roles used by the application.
 * @param activities JSON array of activities that can be performed.
 * @return Response from the API after updating SRA settings.
 */
boost::json::value updateAccessControlContext(Mantids30::Runtime::Logs::AppLog *log, APISyncParameters *proxyParameters, const std::string &appName, const std::string &apiKey, const boost::json::value &scopes, const boost::json::value &roles,
                                const boost::json::value &activities);

/** @brief Fetch JWT configuration using APP and APIKEY variables; return nullopt on failure. */
std::optional<boost::json::value> getApplicationJWTConfig(Mantids30::Runtime::Logs::AppLog *log, uFastAuthD3::APISync::APISyncParameters *proxyParameters,
                                                   const std::map<std::string, std::string> &vars);
/** @brief Fetch the validation key using APP and APIKEY variables; return nullopt on failure. */
std::optional<std::string> getApplicationJWTValidationKey(Mantids30::Runtime::Logs::AppLog *log, uFastAuthD3::APISync::APISyncParameters *proxyParameters,
                                                          const std::map<std::string, std::string> &vars);

/**
 * @brief Read a bounded PNG file and encode it as an image/png base64 data URL.
 * @param log Application logger (must not be null).
 * @param path Path to the PNG file; relative paths use the working directory.
 * @param maxBytes Maximum binary file size before base64 encoding (zero rejects all files).
 * @return A data URL, or nullopt with a warning for unreadable, empty, oversized or malformed files.
 * @note The raster container is inspected without decoding pixels or transforming the image.
 */
std::optional<std::string> loadPNG(Mantids30::Runtime::Logs::AppLog *log, const std::string &path, std::size_t maxBytes);

/**
 * @brief Read a bounded JPEG file and encode it as an image/jpeg base64 data URL.
 * @param log Application logger (must not be null).
 * @param path Path to the JPEG file; relative paths use the working directory.
 * @param maxBytes Maximum binary file size before base64 encoding (zero rejects all files).
 * @return A data URL, or nullopt with a warning for unreadable, empty, oversized or malformed files.
 * @note The raster container is inspected without decoding pixels or transforming the image.
 */
std::optional<std::string> loadJPG(Mantids30::Runtime::Logs::AppLog *log, const std::string &path, std::size_t maxBytes);

/**
 * @brief Synchronize an application's icon and/or logo independently of its permissions.
 * @param log Application logger (must not be null).
 * @param parameters Connection configuration (must not be null).
 * @param appName Application owning the API key.
 * @param apiKey Application synchronization key.
 * @param branding Patch containing icon and/or logo: omit to preserve, null to remove,
 * or a PNG/JPEG/WebP base64 data URL to replace. Decoded limits: 64 KiB icon, 256 KiB logo.
 * @return Server JSON on success; null on transport or HTTP failure. An empty object is successful.
 */
boost::json::value updateApplicationBranding(Mantids30::Runtime::Logs::AppLog *log, APISyncParameters *parameters,
    const std::string &appName, const std::string &apiKey, const boost::json::object &branding);

/**
 * @brief Fetch remote JWT configuration and its validation key, then construct a validator.
 * @param log Application logger (must not be null).
 * @param parameters Connection configuration (must not be null).
 * @param vars Application credentials under APP and APIKEY.
 * @return Configured validator, or nullptr if synchronization or key configuration fails.
 */
std::shared_ptr<Mantids30::DataFormat::JWT> createJWTValidator(Mantids30::Runtime::Logs::AppLog *log,
    APISyncParameters *parameters, const std::map<std::string, std::string> &vars);

} // namespace uFastAuthD3::APISync
