#include "adminportal_endpoints_application_scopes.h"

#include "defs.h"
#include "globals.h"
#include <Mantids30/Runtime/Logs/applog.h>
#include <regex>

using namespace Mantids30::Runtime;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30;
using namespace Mantids30::Protocol;

void AdminPortal_Endpoints_ApplicationsScopes::addEndpoints_Scopes(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;
    endpoints->addEndpoint(HTTP::Method::_POST, "addApplicationScopeToAccount", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &addApplicationScopeToAccount);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeApplicationScopeFromAccount", SecurityRequirements::JWT_COOKIE_AUTH, {"ACCOUNT_MODIFY"}, nullptr, &removeApplicationScopeFromAccount);

    endpoints->addEndpoint(HTTP::Method::_POST, "createApplicationScope", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &createApplicationScope);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeApplicationScope", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &removeApplicationScope);
    endpoints->addEndpoint(HTTP::Method::_PUT, "addApplicationScopeToRole", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &addApplicationScopeToRole);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeApplicationScopeFromRole", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &removeApplicationScopeFromRole);
    endpoints->addEndpoint(HTTP::Method::_GET, "searchApplicationScopes", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_READ"}, nullptr, &searchApplicationScopes);
}

APIReturn AdminPortal_Endpoints_ApplicationsScopes::addApplicationScopeToAccount(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input values
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string scopeId (DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""));
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (appName.empty() || scopeId.empty() || accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Parameters cannot be empty"};
    }

    // Perform the operation
    if (!Globals::getIdentityManager()->applicationScopes->addApplicationScopeToAccount(authClientDetails,request.jwtToken->getSubject() ,{appName, scopeId}, accountUUID))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Internal Error"};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationsScopes::removeApplicationScopeFromAccount(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    // Extract and validate input values
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string scopeId (DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""));
    std::string accountUUID (DataFormat::JSON::ASSTRING(*request.inputJSON, "accountUUID", ""));

    if (appName.empty() || scopeId.empty() || accountUUID.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Parameters cannot be empty"};
    }

    // Perform the operation
    if (!Globals::getIdentityManager()->applicationScopes->removeApplicationScopeFromAccount(authClientDetails,request.jwtToken->getSubject() ,{appName, scopeId}, accountUUID))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Internal Error"};
    }
    return response;
}
APIReturn AdminPortal_Endpoints_ApplicationsScopes::createApplicationScope(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string scopeId (DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""));
    std::string scopeDescription (DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeDescription", ""));

    // Validate input parameters
    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Application name cannot be empty"};
    }

    if (scopeId.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Scope ID cannot be empty"};
    }

    // Validate scopeId format: [0-9A-Z_]+
    const std::regex scopeIdPattern("^[0-9A-Z_-]+$");
    if (!std::regex_match(scopeId, scopeIdPattern))
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Scope ID must match the pattern [0-9A-Z_-]+"};
    }

    // Don't modify scope from our directory.
    if (appName == IAM_ADMPORTAL_APPNAME)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Can't add application scope to the IAM"};
    }

    if (!Globals::getIdentityManager()->applicationScopes->createApplicationScope(authClientDetails,request.jwtToken->getSubject() ,{appName, scopeId, scopeDescription}))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "The application scope may already exist."};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationsScopes::removeApplicationScope(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string scopeId (DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""));

    // Validate input parameters
    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Application name cannot be empty"};
    }

    if (scopeId.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_parameters", "Scope ID cannot be empty"};
    }

    // Don't modify scope from our directory.
    if (appName == IAM_ADMPORTAL_APPNAME)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Can't remove application scope to the IAM"};
    }

    if (!Globals::getIdentityManager()->applicationScopes->removeApplicationScope(authClientDetails,request.jwtToken->getSubject() ,{appName, scopeId}))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Internal Error"};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationsScopes::addApplicationScopeToRole(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    if (!Globals::getIdentityManager()->applicationScopes->addApplicationScopeToRole(authClientDetails,request.jwtToken->getSubject(),
                                                                                    {std::string(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", "")),
                                                                                     std::string(DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""))},
                                                                                    DataFormat::JSON::ASSTRING(*request.inputJSON, "roleName", "")))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to add the application scope to the role."};
    }

    return response;
}
APIReturn AdminPortal_Endpoints_ApplicationsScopes::removeApplicationScopeFromRole(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    if (!Globals::getIdentityManager()->applicationScopes->removeApplicationScopeFromRole(authClientDetails,request.jwtToken->getSubject(),
                                                                                        {std::string(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", "")),
                                                                                         std::string(DataFormat::JSON::ASSTRING(*request.inputJSON, "scopeId", ""))},
                                                                                        DataFormat::JSON::ASSTRING(*request.inputJSON, "roleName", "")))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Internal Error"};
    }

    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationsScopes::searchApplicationScopes(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    return Globals::getIdentityManager()->applicationScopes->searchApplicationScopes(*request.inputJSON);
}
