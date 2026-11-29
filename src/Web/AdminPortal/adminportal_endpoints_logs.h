/** @file @brief Dedicated administration endpoints for sessions and audit logs. */
#pragma once

#include <Mantids30/Server/WebRESTFul/api_restful_endpoints.h>

/** @brief Keep log browsing separate from configuration and account mutations. */
class AdminPortal_Endpoints_Logs
{
public:
    using Endpoints = Mantids30::Server::WebRESTFul::RESTful::Endpoints;
    using APIReturn = Mantids30::Protocol::HTTP::APIReturn;
    using RequestContext = Mantids30::Server::WebRESTFul::RESTful::RequestContext;
    using ClientDetails = Mantids30::Server::WebRESTFul::Sessions::ClientDetails;

protected:
    /** @brief Register log reads behind cookie authentication and domain read scopes. */
    static void addEndpoints_Logs(const std::shared_ptr<Endpoints> &endpoints);
    /** @brief List open active and renewable idle sessions across accounts. */
    static APIReturn searchLoggedInUsers(void *, const RequestContext &request, ClientDetails &);
    /** @brief Search historical application sessions across accounts. */
    static APIReturn searchLoginHistory(void *, const RequestContext &request, ClientDetails &);
    /** @brief Search successful, failed and credential-change-required factor checks. */
    static APIReturn searchAuthenticationEvents(void *, const RequestContext &request, ClientDetails &);
    /** @brief Search all persisted security event categories. */
    static APIReturn searchSecurityAudit(void *, const RequestContext &request, ClientDetails &);

private:
    /** @brief Validate bounded filters before accessing the database. */
    static APIReturn search(std::string_view view, const RequestContext &request);
};
