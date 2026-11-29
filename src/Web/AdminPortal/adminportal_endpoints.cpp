#include "adminportal_endpoints.h"
#include "globals.h"

using namespace Mantids30;

void AdminPortal_Endpoints::addEndpoints(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;
    // The response covers all four domains, so every corresponding read scope is required.
    endpoints->addEndpoint(Protocol::HTTP::Method::GET, "getDashboard", SecurityRequirements::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ", "APP_READ", "CONFIG_READ"}, nullptr, &getDashboard);
    addEndpoints_AccountCredentials(endpoints);
    addEndpoints_Accounts(endpoints);
    addEndpoints_Scopes(endpoints);
    addEndpoints_Applications(endpoints);
    addEndpoints_Roles(endpoints);
    addEndpoints_AuthController(endpoints);
    addEndpoints_Activities(endpoints);
}

AdminPortal_Endpoints::APIReturn AdminPortal_Endpoints::getDashboard(void *, const RequestContext &, ClientDetails &)
{
    const auto dashboard = Globals::getIdentityManager()->getAdminDashboard();
    if (!dashboard)
    {
        return {Protocol::HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "dashboard_unavailable", "Dashboard statistics could not be read"};
    }
    return *dashboard;
}

boost::json::array AdminPortal_Endpoints::scopeListtoJSON(const std::set<ApplicationScope> &scopes)
{
    boost::json::array x{};
    for (const ApplicationScope &scope : scopes)
    {
        boost::json::object entry{
            {"appName",     scope.appName},
            {"id",          scope.id},
            {"description", Globals::getIdentityManager()->applicationScopes->getApplicationScopeDescription(scope)},
        };
        x.push_back(entry);
    }
    return x;
}

std::set<ApplicationScope> AdminPortal_Endpoints::iScopesLeftListForRole(const std::string &appName, const std::string &roleName)
{
    std::set<ApplicationScope> scopesLeft = Globals::getIdentityManager()->applicationScopes->listApplicationScopes(appName);
    std::set<ApplicationScope> roleScopes = Globals::getIdentityManager()->applicationScopes->getRoleApplicationScopes(appName, roleName);

    for (const ApplicationScope &roleScope : roleScopes)
    {
        scopesLeft.erase(roleScope);
    }

    return scopesLeft;
}
