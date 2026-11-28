#pragma once

#include <Mantids30/Server/WebRESTFul/api_restful_endpoints.h>
#include <Mantids30/DataFormat/JSON/json.h>
#include <Mantids30/Protocol/HTTP/httpv1_base.h>

#include "IdentityManager/identitymanager.h"

// This template is for FastRPC
class AppSync_Endpoints
{
public:
    using Endpoints = Mantids30::Server::WebRESTFul::RESTful::Endpoints;
    using APIReturn = Mantids30::Protocol::HTTP::APIReturn;
    using RequestContext = Mantids30::Server::WebRESTFul::RESTful::RequestContext;
    using HTTPv1_Base = Mantids30::Protocol::HTTP::HTTPv1_Base;
    using ClientDetails = Mantids30::Server::WebRESTFul::Sessions::ClientDetails;
    using JWT = ::Mantids30::DataFormat::JWT;

    /**
    * @brief Adds the available login authentication methods as server functions.
    * @param methods The Endpoints to which the authentication methods will be added.
    */
    static void addAPIEndpoints(const std::shared_ptr<Endpoints> &endpoints);

    // Remote triggered:
    static APIReturn getApplicationAccountsList(void *context, const RequestContext &request, ClientDetails &authClientDetails);
    static APIReturn getApplicationJWTConfig(void *context, const RequestContext &request, ClientDetails &authClientDetails);
    //static APIReturn getApplicationJWTSigningKey(void *context, const RequestContext &request, ClientDetails &authClientDetails);
    static APIReturn getApplicationJWTValidationKey(void *context, const RequestContext &request, ClientDetails &authClientDetails);
    static APIReturn updateAccessControlContext(void *context, const RequestContext &request, ClientDetails &authClientDetails);
    /** @brief Synchronize only branding, authenticated by the application API key. */
    static APIReturn updateApplicationBranding(void *context, const RequestContext &request, ClientDetails &authClientDetails);

    /////////////////////////////////
    static void updateAppScopes(const std::string &appName, const std::string &ipAddress, const boost::json::array &proposedScopes);
    static void updateAppRoles(const std::string &appName, const std::string &ipAddress, const boost::json::array &proposedRoles);
    static void updateAppActivities(const std::string &appName, const std::string &ipAddress, const boost::json::array &proposedActivities);

private:
    static AppSync_Endpoints::APIReturn validateAndFetchApplicationAttributes(const RequestContext &request, ClientDetails &authClientDetails, std::string &appName,
                                                                              std::optional<IdentityManager::Applications::ApplicationAttributes> &attribs);
};
