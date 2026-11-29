/** @file @brief Administration dashboard and OS resource monitoring endpoints. */
#pragma once

#include <Mantids30/Server/WebRESTFul/api_restful_endpoints.h>

/** @brief Group read-only operational monitoring independently of identity management. */
class AdminPortal_Endpoints_Monitoring
{
public:
    using Endpoints = Mantids30::Server::WebRESTFul::RESTful::Endpoints;
    using APIReturn = Mantids30::Protocol::HTTP::APIReturn;
    using RequestContext = Mantids30::Server::WebRESTFul::RESTful::RequestContext;
    using ClientDetails = Mantids30::Server::WebRESTFul::Sessions::ClientDetails;

protected:
    /** @brief Register authenticated monitoring reads with their required scopes. */
    static void addEndpoints_Monitoring(const std::shared_ptr<Endpoints> &endpoints);

    /** @brief Return aggregate account, session, activity and security statistics. */
    static APIReturn getDashboard(void *context, const RequestContext &request, ClientDetails &authClientDetails);

    /** @brief Return bounded OS resource history for resolution 3s, 1m or 60m. */
    static APIReturn getResourceHistory(void *context, const RequestContext &request, ClientDetails &authClientDetails);
};
