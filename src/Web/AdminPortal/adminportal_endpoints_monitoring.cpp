/** @file @brief Register and serve dashboard and resource monitoring reads. */
#include "adminportal_endpoints_monitoring.h"
#include "globals.h"

#include <Mantids30/DataFormat/JSON/json.h>
#include <algorithm>
#include <array>
#include <stdexcept>
#include <string_view>

using namespace Mantids30;

void AdminPortal_Endpoints_Monitoring::addEndpoints_Monitoring(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;
    // The response covers all four domains, so every corresponding read scope is required.
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "getDashboard", SecurityRequirements::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ", "APP_READ", "CONFIG_READ"}, nullptr, &getDashboard);
    // OS process and host information is restricted to configuration readers.
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "getResourceHistory", SecurityRequirements::JWT_COOKIE_AUTH,
                           {"CONFIG_READ"}, nullptr, &getResourceHistory);
}

AdminPortal_Endpoints_Monitoring::APIReturn AdminPortal_Endpoints_Monitoring::getDashboard(void *, const RequestContext &, ClientDetails &)
{
    const auto dashboard = Globals::getIdentityManager()->getAdminDashboard();
    if (!dashboard)
    {
        return {Protocol::HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "dashboard_unavailable", "Dashboard statistics could not be read"};
    }
    return *dashboard;
}

AdminPortal_Endpoints_Monitoring::APIReturn AdminPortal_Endpoints_Monitoring::getResourceHistory(void *, const RequestContext &request, ClientDetails &)
{
    const auto resolution = DataFormat::JSON::ASSTRING(*request.inputJSON, "resolution", "");
    constexpr std::array<std::string_view, 3> resolutions{"3s", "1m", "60m"};
    if (std::find(resolutions.begin(), resolutions.end(), resolution) == resolutions.end())
    {
        return {Protocol::HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_resolution", "Resolution must be 3s, 1m or 60m"};
    }
    if (!Globals::pConfig.get<bool>("ResourceMonitor.Enabled", true))
    {
        return {Protocol::HTTP::Status::Code::S_503_SERVICE_UNAVAILABLE, "resources_disabled", "Resource monitoring is disabled in Global settings"};
    }
    try
    {
        // Copy an existing history; API reads never trigger OS sampling.
        return Globals::resourceSensing.history(std::string(resolution));
    }
    catch (const std::invalid_argument &)
    {
        return {Protocol::HTTP::Status::Code::S_503_SERVICE_UNAVAILABLE, "resources_unavailable", "Resource sensing has not started"};
    }
}

