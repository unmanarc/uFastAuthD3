#include "adminportal_endpoints_application_activities.h"

#include <Mantids30/DataFormat/JSON/json_accessors_array.h>
#include "globals.h"
#include <Mantids30/Runtime/Logs/applog.h>
#include <optional>
#include <string>

using namespace Mantids30::Runtime;
using namespace Mantids30::Protocol::HTTP;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30::Server::WebRESTFul;
using namespace Mantids30;

using namespace Mantids30::Protocol;

void AdminPortal_Endpoints_ApplicationActivities::addEndpoints_Activities(const std::shared_ptr<Endpoints> &endpoints)
{
    using SecurityRequirements = Mantids30::Server::WebRESTFul::Security::Requirements;

    endpoints->addEndpoint(HTTP::Method::_GET, "getActivityInfo", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_READ"}, nullptr, &getActivityInfo);
    endpoints->addEndpoint(HTTP::Method::_GET, "listApplicationActivities", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_READ"}, nullptr, &listApplicationActivities);
    endpoints->addEndpoint(HTTP::Method::_POST, "createApplicationActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &createApplicationActivity);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeApplicationActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &removeApplicationActivity);

    endpoints->addEndpoint(HTTP::Method::_PATCH, "updateActivityDescription", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &updateActivityDescription);
    endpoints->addEndpoint(HTTP::Method::_PATCH, "updateActivityParentActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &updateActivityParentActivity);

    endpoints->addEndpoint(HTTP::Method::_POST, "addSchemeToApplicationActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &addSchemeToApplicationActivity);
    endpoints->addEndpoint(HTTP::Method::_DELETE, "removeSchemeFromApplicationActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &removeSchemeFromApplicationActivity);

    endpoints->addEndpoint(HTTP::Method::_PATCH, "updateDefaultSchemeOnApplicationActivity", SecurityRequirements::JWT_COOKIE_AUTH, {"APP_MODIFY"}, nullptr, &updateDefaultSchemeOnApplicationActivity);
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::updateDefaultSchemeOnApplicationActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    uint32_t schemeId = DataFormat::JSON::ASUINT(*request.inputJSON, "schemeId", 0);

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (schemeId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Scheme ID is required"};
    }

    if (!Globals::getIdentityManager()->applicationActivities->setApplicationActivityDefaultScheme(authClientDetails,request.jwtToken->getSubject(), appName, activityName, schemeId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to set the default authentication scheme on the activity."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::addSchemeToApplicationActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    uint32_t schemeId = DataFormat::JSON::ASUINT(*request.inputJSON, "schemeId", 0);

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (schemeId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Scheme ID is required"};
    }

    if (!Globals::getIdentityManager()->applicationActivities->addAuthenticationSchemeToApplicationActivity(authClientDetails,request.jwtToken->getSubject(), appName, activityName, schemeId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to add the authentication scheme to the activity."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::removeSchemeFromApplicationActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    uint32_t schemeId = DataFormat::JSON::ASUINT(*request.inputJSON, "schemeId", 0);

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (schemeId == 0)
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Scheme ID is required"};
    }

    if (!Globals::getIdentityManager()->applicationActivities->removeAuthenticationSchemeFromApplicationActivity(authClientDetails,request.jwtToken->getSubject(), appName, activityName, schemeId))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to remove the authentication scheme from the activity."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::updateActivityDescription(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    std::string activityDescription (DataFormat::JSON::ASSTRING(*request.inputJSON, "activityDescription", ""));

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (activityDescription.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity description cannot be empty."};
    }

    if (!Globals::getIdentityManager()->applicationActivities->setApplicationActivityDescription(authClientDetails,request.jwtToken->getSubject(), appName, activityName, activityDescription))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to update the activity description."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::updateActivityParentActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    std::string parentActivityName (DataFormat::JSON::ASSTRING(*request.inputJSON, "parentActivityName", ""));

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (!Globals::getIdentityManager()->applicationActivities->setApplicationActivityParentActivity(authClientDetails,request.jwtToken->getSubject(), appName, activityName, parentActivityName))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to update the activity parent activity."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::getActivityInfo(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activitity name is required"};
    }

    // Details:
    std::map<std::string, IdentityManager::ApplicationActivities::ActivityData> activities = Globals::getIdentityManager()->applicationActivities->listApplicationActivities(appName);

    if (activities.find(activityName) == activities.end())
    {
        return {HTTP::Status::Code::S_404_NOT_FOUND, "not_found", "Activitity name not found in this application"};
    }

    // Build the allActivities array
    boost::json::array allActivities{};
    for (const auto &activity : activities)
    {
        boost::json::object jActivity{
            {"name", activity.first},
        };
        DataFormat::JSON::ARRAY_APPEND(allActivities, jActivity);
    }

    // Activity Schemes:
    std::set<uint32_t> authSchemes = Globals::getIdentityManager()->applicationActivities->listAuthenticationSchemesForApplicationActivity(appName, activityName);
    // All Schemes:
    std::map<uint32_t, std::string> allSchemes = Globals::getIdentityManager()->authController->listAuthenticationSchemes();

    // Build the schemes arrays
    boost::json::array schemes{};
    boost::json::array leftSchemes{};

    for (const auto &scheme : allSchemes)
    {
        boost::json::object jScheme{
            {"id",   scheme.first},
            {"name", scheme.second},
        };
        if (authSchemes.find(scheme.first) != authSchemes.end())
        {
            DataFormat::JSON::ARRAY_APPEND(schemes, jScheme);
        }
        else
        {
            DataFormat::JSON::ARRAY_APPEND(leftSchemes, jScheme);
        }
    }

    std::optional<uint32_t> defaultScheme = Globals::getIdentityManager()->applicationActivities->getApplicationActivityDefaultScheme(appName, activityName);

    return boost::json::object{
        {"details",       activities[activityName].toJSON()},
        {"allActivities", allActivities},
        {"schemes",       schemes},
        {"leftSchemes",   leftSchemes},
        {"defaultScheme", defaultScheme ? *defaultScheme : boost::json::value{}},
    };
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::listApplicationActivities(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    boost::json::array responseJSON{};

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    std::map<std::string, IdentityManager::ApplicationActivities::ActivityData> activities = Globals::getIdentityManager()->applicationActivities->listApplicationActivities(appName);


    for (const auto &activity : activities)
    {
        boost::json::value jActivity{};

        jActivity = activity.second.toJSON();
        jActivity.as_object()["name"] = activity.first;

        DataFormat::JSON::ARRAY_APPEND(responseJSON,jActivity);
    }

    return responseJSON;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::createApplicationActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));
    std::string activityDescription (DataFormat::JSON::ASSTRING(*request.inputJSON, "activityDescription", ""));

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name cannot be empty."};
    }

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityDescription.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity description cannot be empty."};
    }

    if (!Globals::getIdentityManager()->applicationActivities->createApplicationActivity(authClientDetails,request.jwtToken->getSubject(), appName, activityName, activityDescription))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to create the new activity.\nThe activity ID may already exist."};
    }
    return response;
}

APIReturn AdminPortal_Endpoints_ApplicationActivities::removeApplicationActivity(void *context, const RequestContext &request, ClientDetails &authClientDetails)
{
    APIReturn response;

    std::string appName(DataFormat::JSON::ASSTRING(*request.inputJSON, "appName", ""));
    std::string activityName(DataFormat::JSON::ASSTRING(*request.inputJSON, "activityName", ""));

    if (appName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Application name is required"};
    }

    if (activityName.empty())
    {
        return {HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_request", "Activity name is required"};
    }

    if (!Globals::getIdentityManager()->applicationActivities->removeApplicationActivity(authClientDetails,request.jwtToken->getSubject(), appName, activityName))
    {
        return {HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "internal_error", "Failed to remove the activity."};
    }
    return response;
}
