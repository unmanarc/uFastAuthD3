#include "config_builder.h"
#include "apisync.h"

using namespace uFastAuthD3::ConfigBuilder::DataFormat_JWT;
using LocalBuilder = Mantids30::ConfigBuilder::DataFormat_JWT::Builder;
using Mantids30::Runtime::Logs::LogLevel;

std::shared_ptr<Mantids30::DataFormat::JWT> Builder::createJWTValidator(
    Mantids30::Runtime::Logs::AppLog *log, const boost::property_tree::ptree &ptr,
    const std::string &configClassName, const std::map<std::string, std::string> &vars)
{
    if (!ptr.get<bool>(configClassName + ".UseAPISync", false))
    {
        return LocalBuilder::createJWTValidator(log, ptr, configClassName, vars);
    }

    // An explicitly selected remote mode must never fall back to local key generation.
    const auto syncConfig = ptr.get_child_optional("APISync");
    if (!syncConfig)
    {
        log->log0(__func__, LogLevel::ERROR, "Missing APISync configuration for remote JWT validation.");
        return nullptr;
    }
    APISync::APISyncParameters parameters;
    parameters.loadFromInfoTree(*syncConfig);
    if (parameters.apiSyncHost.empty())
    {
        log->log0(__func__, LogLevel::ERROR, "Missing APISyncHost for remote JWT validation.");
        return nullptr;
    }
    return APISync::createJWTValidator(log, &parameters, vars);
}

std::shared_ptr<Mantids30::DataFormat::JWT> Builder::createJWTValidator(
    Mantids30::Runtime::Logs::AppLog *log, const std::string &algorithm, const std::string &key)
{
    return LocalBuilder::createJWTValidator(log, algorithm, key);
}

std::shared_ptr<Mantids30::DataFormat::JWT> Builder::createJWTSigner(
    Mantids30::Runtime::Logs::AppLog *log, const boost::property_tree::ptree &ptr,
    const std::string &configClassName, const std::map<std::string, std::string> &vars)
{
    if (ptr.get<bool>(configClassName + ".UseAPISync", false))
    {
        log->log0(__func__, LogLevel::ERROR, "Remote JWT signing is not supported.");
        return nullptr;
    }
    return LocalBuilder::createJWTSigner(log, ptr, configClassName, vars);
}
