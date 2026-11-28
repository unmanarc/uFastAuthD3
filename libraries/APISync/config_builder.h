#pragma once

#include <Mantids30/ConfigBuilder/DataFormat_JWT/config_builder.h>

namespace uFastAuthD3::ConfigBuilder::DataFormat_JWT {

/** @brief Overlay selecting local Mantids30 JWT configuration or remote APISync validation. */
class Builder
{
public:
    /**
     * @brief Create a validator from local keys or download its algorithm and key.
     * @param log Non-null application logger.
     * @param ptr Configuration containing the JWT settings and optional APISync block.
     * @param configClassName JWT settings path; its UseAPISync flag defaults to false.
     * @param vars Application credentials under APP and APIKEY for remote validation.
     * @return Configured validator, or nullptr on failure. Remote failures never use local keys.
     */
    static std::shared_ptr<Mantids30::DataFormat::JWT> createJWTValidator(
        Mantids30::Runtime::Logs::AppLog *log, const boost::property_tree::ptree &ptr,
        const std::string &configClassName, const std::map<std::string, std::string> &vars = {});

    /**
     * @brief Delegate explicit-key validation to the normal Mantids30 JWT builder.
     * @param log Non-null application logger.
     * @param algorithm JWT algorithm name.
     * @param key Shared secret or public validation key.
     * @return Configured validator, or nullptr on failure.
     */
    static std::shared_ptr<Mantids30::DataFormat::JWT> createJWTValidator(
        Mantids30::Runtime::Logs::AppLog *log, const std::string &algorithm, const std::string &key);

    /**
     * @brief Create a local signer; reject remote mode because APISync does not provide signing keys.
     * @param log Non-null application logger.
     * @param ptr Configuration containing the JWT settings.
     * @param configClassName JWT settings path; its UseAPISync flag defaults to false.
     * @param vars Variables forwarded to the local Mantids30 builder.
     * @return Configured local signer, or nullptr on failure or remote mode.
     */
    static std::shared_ptr<Mantids30::DataFormat::JWT> createJWTSigner(
        Mantids30::Runtime::Logs::AppLog *log, const boost::property_tree::ptree &ptr,
        const std::string &configClassName, const std::map<std::string, std::string> &vars = {});
};

} // namespace uFastAuthD3::ConfigBuilder::DataFormat_JWT
