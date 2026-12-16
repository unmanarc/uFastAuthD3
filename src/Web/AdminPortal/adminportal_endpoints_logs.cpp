/** @file @brief Validate and dispatch read-only administration log searches. */
#include "adminportal_endpoints_logs.h"
#include "globals.h"

#include <algorithm>
#include <array>
#include <string_view>

using namespace Mantids30;

namespace
{
/** @brief Accept JSON integer counts without coercing strings, fractions or negative values. */
bool boundedInteger(const boost::json::value &value, uint64_t minimum, uint64_t maximum)
{
    return (value.is_uint64() && value.as_uint64() >= minimum && value.as_uint64() <= maximum) ||
           (value.is_int64() && value.as_int64() >= 0 && static_cast<uint64_t>(value.as_int64()) >= minimum &&
            static_cast<uint64_t>(value.as_int64()) <= maximum);
}
}

void AdminPortal_Endpoints_Logs::addEndpoints_Logs(const std::shared_ptr<Endpoints> &endpoints)
{
    using Security = Server::WebRESTFul::Security::Requirements;
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "searchLoggedInUsers", Security::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ", "APP_READ"}, nullptr, &searchLoggedInUsers);
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "searchLoginHistory", Security::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ", "APP_READ"}, nullptr, &searchLoginHistory);
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "searchAuthenticationEvents", Security::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ"}, nullptr, &searchAuthenticationEvents);
    // The audit spans account, application, authentication and configuration changes.
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "searchSecurityAudit", Security::JWT_COOKIE_AUTH,
                           {"ACCOUNT_READ", "AUTH_READ", "APP_READ", "CONFIG_READ"}, nullptr, &searchSecurityAudit);
}

AdminPortal_Endpoints_Logs::APIReturn AdminPortal_Endpoints_Logs::search(std::string_view view, const RequestContext &request)
{
    const APIReturn invalid{Protocol::HTTP::Status::Code::S_400_BAD_REQUEST, "invalid_log_filters",
                           "Use valid log filters, a page size of 1–100, and an ordered UTC date range"};
    if (!request.inputJSON || !request.inputJSON->is_object())
    {
        return invalid;
    }
    const auto &input = request.inputJSON->as_object();
    for (const auto field : {"search", "accountUUID", "appName", "ip", "status", "category", "sort", "direction"})
    {
        const auto value = input.if_contains(field);
        if (value && (!value->is_string() || value->as_string().size() > 256))
        {
            return invalid;
        }
    }
    for (const auto field : {"start", "length", "from", "to"})
    {
        const auto value = input.if_contains(field);
        const uint64_t maximum = std::string_view(field) == "length" ? 100 :
                                 std::string_view(field) == "start" ? 10000000 : 253402300799ULL;
        if (value && !boundedInteger(*value, std::string_view(field) == "length" ? 1 : 0, maximum))
        {
            return invalid;
        }
    }
    const auto &data = *request.inputJSON;
    const auto status = DataFormat::JSON::ASSTRING(data, "status", "all");
    const auto category = DataFormat::JSON::ASSTRING(data, "category", "all");
    const auto sort = DataFormat::JSON::ASSTRING(data, "sort", "occurredAt");
    const auto direction = DataFormat::JSON::ASSTRING(data, "direction", "desc");
    const bool sessions = view == "current" || view == "history";
    const std::array<std::string_view, 7> sessionStates{"all", "open", "active", "idle", "closed", "expired", "ended"};
    const std::array<std::string_view, 5> checkStates{"all", "success", "failed", "expired_credential", "change_required"};
    const std::array<std::string_view, 10> categories{"all", "accounts", "credentials", "slots", "schemes", "fields", "applications", "roles", "activities", "scopes"};
    const std::array<std::string_view, 6> sorts{"occurredAt", "accountUUID", "appName", "ip", "status", "category"};
    bool validStatus = sessions ? std::find(sessionStates.begin(), sessionStates.end(), status) != sessionStates.end() :
                                 std::find(checkStates.begin(), checkStates.end(), status) != checkStates.end();
    if (view == "audit")
    {
        validStatus = status == "all";
        for (uint8_t action = 0; action <= static_cast<uint8_t>(SecurityEventAction::ENABLE); ++action)
        {
            validStatus = validStatus || status == SecurityEventActionToString(static_cast<SecurityEventAction>(action));
        }
    }
    if (!validStatus || (view == "current" && status != "all" && status != "open" && status != "active" && status != "idle") ||
        std::find(categories.begin(), categories.end(), category) == categories.end() ||
        (view != "audit" && category != "all") || std::find(sorts.begin(), sorts.end(), sort) == sorts.end() ||
        (direction != "asc" && direction != "desc") ||
        (input.contains("from") && input.contains("to") && DataFormat::JSON::ASUINT64(data, "from", 0) > DataFormat::JSON::ASUINT64(data, "to", 0)))
    {
        return invalid;
    }
    const auto result = Globals::getIdentityManager()->searchAdminLogs(view, data);
    if (!result)
    {
        return {Protocol::HTTP::Status::Code::S_500_INTERNAL_SERVER_ERROR, "logs_unavailable", "Log records could not be read"};
    }
    return *result;
}

AdminPortal_Endpoints_Logs::APIReturn AdminPortal_Endpoints_Logs::searchLoggedInUsers(void *, const RequestContext &request, ClientDetails &)
{
    return search("current", request);
}

AdminPortal_Endpoints_Logs::APIReturn AdminPortal_Endpoints_Logs::searchLoginHistory(void *, const RequestContext &request, ClientDetails &)
{
    return search("history", request);
}

AdminPortal_Endpoints_Logs::APIReturn AdminPortal_Endpoints_Logs::searchAuthenticationEvents(void *, const RequestContext &request, ClientDetails &)
{
    return search("authentication", request);
}

AdminPortal_Endpoints_Logs::APIReturn AdminPortal_Endpoints_Logs::searchSecurityAudit(void *, const RequestContext &request, ClientDetails &)
{
    return search("audit", request);
}
