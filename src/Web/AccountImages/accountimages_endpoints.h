/** @file @brief Shared authenticated profile image endpoints for user and admin portals. */
#pragma once

#include <Mantids30/Server/WebRESTFul/api_restful_endpoints.h>

/** @brief Keep profile image registration and handling separate from portal dispatchers. */
class AccountImages_Endpoints
{
protected:
    using Endpoints = Mantids30::Server::WebRESTFul::RESTful::Endpoints;
    using APIReturn = Mantids30::Protocol::HTTP::APIReturn;
    using RequestContext = Mantids30::Server::WebRESTFul::RESTful::RequestContext;
    using ClientDetails = Mantids30::Server::WebRESTFul::Sessions::ClientDetails;

    /** @brief Register profile reads behind verified access-token cookie authentication. */
    static void addEndpoints_ProfileImages(const std::shared_ptr<Endpoints> &endpoints);
    /** @brief Return the authenticated subject's visible original profile image. */
    static APIReturn getProfileImage(void *, const RequestContext &request, ClientDetails &);
};
