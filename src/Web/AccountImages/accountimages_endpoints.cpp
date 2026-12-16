/** @file @brief Register and serve authenticated account profile images. */
#include "accountimages_endpoints.h"
#include "globals.h"

using namespace Mantids30;

void AccountImages_Endpoints::addEndpoints_ProfileImages(const std::shared_ptr<Endpoints> &endpoints)
{
    // The current subject needs no account-directory permission to read their own photo.
    endpoints->addEndpoint(Protocol::HTTP::Method::_GET, "getProfileImage",
        Server::WebRESTFul::Security::Requirements::JWT_COOKIE_AUTH, {}, nullptr, &getProfileImage);
}

AccountImages_Endpoints::APIReturn AccountImages_Endpoints::getProfileImage(void *, const RequestContext &request, ClientDetails &)
{
    // This group is registered only on authenticated user/admin portals, never on login.
    const auto fields = Globals::getIdentityManager()->accounts->getAccountDetailFieldValues(request.jwtToken->getSubject());
    const auto photo = fields.find("PROFILE_IMAGE");
    boost::json::value image;
    if (photo != fields.end() && photo->second.fieldType == "IMAGE" && photo->second.value && !photo->second.value->empty())
    {
        image = *photo->second.value;
    }
    APIReturn response(boost::json::object{{"image", image}});
    response.addHeader("Cache-Control", "no-store");
    return response;
}
