#include "adminportal_endpoints_settings.h"
#include "globals.h"
#include <stdexcept>

using namespace Mantids30;

void AdminPortal_Endpoints_Settings::addEndpoints_Settings(const std::shared_ptr<Endpoints> &endpoints)
{
    using Requirements = Server::WebRESTFul::Security::Requirements;
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "getGlobalSettings", Requirements::JWT_COOKIE_AUTH,
                           {"CONFIG_READ"}, nullptr, &getGlobalSettings);
    endpoints->addEndpoint(Protocol::HTTP::Method::_PUT, "updateGlobalSettings", Requirements::JWT_COOKIE_AUTH,
                           {"CONFIG_WRITE"}, nullptr, &updateGlobalSettings);
    endpoints->addEndpoint(Protocol::HTTP::Method::_POST, "restartService", Requirements::JWT_COOKIE_AUTH,
                           {"CONFIG_WRITE"}, nullptr, &restartService);
}

AdminPortal_Endpoints_Settings::APIReturn AdminPortal_Endpoints_Settings::getGlobalSettings(void *, const RequestContext &, ClientDetails &)
{
    return Globals::globalSettings.snapshot();
}

AdminPortal_Endpoints_Settings::APIReturn AdminPortal_Endpoints_Settings::updateGlobalSettings(void *, const RequestContext &request, ClientDetails &client)
{
    try
    {
        const auto result = Globals::globalSettings.update(*request.inputJSON);
        LOG_APP->log2(__func__, request.jwtToken->getSubject(), client.ipAddress, Runtime::Logs::LogLevel::SECURITY_ALERT,
                      "Global settings saved; restart required: %s", result.at("restartRequired").as_bool() ? "yes" : "no");
        return result;
    }
    catch (const std::invalid_argument &error)
    {
        return {Protocol::HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_settings", error.what()};
    }
    catch (const std::logic_error &error)
    {
        return {Protocol::HTTP::Status::Code::S_409_CONFLICT, "settings_conflict", error.what()};
    }
    catch (const std::exception &error)
    {
        LOG_APP->log0(__func__, Runtime::Logs::LogLevel::ERR, "Cannot save global settings: %s", error.what());
        return {Protocol::HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "settings_write_failed", "Global settings could not be saved"};
    }
}

AdminPortal_Endpoints_Settings::APIReturn AdminPortal_Endpoints_Settings::restartService(void *, const RequestContext &request, ClientDetails &client)
{
    if (!request.inputJSON->is_object() || !request.inputJSON->as_object().if_contains("confirm") ||
        request.inputJSON->at("confirm") != boost::json::value(true))
    {
        return {Protocol::HTTP::Status::Code::S_400_BAD_REQUEST, "confirmation_required", "Confirm the service restart"};
    }
    try
    {
        if (!Globals::globalSettings.requestRestart())
        {
            return {Protocol::HTTP::Status::Code::S_409_CONFLICT, "restart_unavailable", "A restart is unavailable or already pending"};
        }
        LOG_APP->log2(__func__, request.jwtToken->getSubject(), client.ipAddress, Runtime::Logs::LogLevel::SECURITY_ALERT,
                      "Service restart requested");
        return boost::json::object{{"restartPending", true}};
    }
    catch (const std::exception &)
    {
        return {Protocol::HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "restart_failed", "Could not schedule the service restart"};
    }
}
