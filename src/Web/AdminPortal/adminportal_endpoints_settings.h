/** @file @brief Scope-protected global configuration and process restart API. */
#pragma once
#include <Mantids30/Server/WebRESTFul/api_restful_endpoints.h>

/** @brief Expose only allowlisted global settings to configuration administrators. */
class AdminPortal_Endpoints_Settings
{
protected:
    using Endpoints = Mantids30::Server::WebRESTFul::RESTful::Endpoints;
    using APIReturn = Mantids30::Protocol::HTTP::APIReturn;
    using RequestContext = Mantids30::Server::WebRESTFul::RESTful::RequestContext;
    using ClientDetails = Mantids30::Server::WebRESTFul::Sessions::ClientDetails;
    /** @brief Register reads, validated saves and explicit restarts with separate scopes. */
    static void addEndpoints_Settings(const std::shared_ptr<Endpoints> &endpoints);
    /** @brief Return saved and active values with pending-restart metadata. */
    static APIReturn getGlobalSettings(void *, const RequestContext &, ClientDetails &);
    /** @brief Persist a complete update after strict validation and a revision check. */
    static APIReturn updateGlobalSettings(void *, const RequestContext &, ClientDetails &);
    /** @brief Schedule one delayed restart after explicit user confirmation. */
    static APIReturn restartService(void *, const RequestContext &, ClientDetails &);
};
