#include "globals.h"

LoginDirectoryManager *Globals::loginDirManager = nullptr;
IdentityManager *Globals::identityManager = nullptr;
std::shared_ptr<Mantids30::Runtime::Logs::AppLog> Globals::appLog = nullptr;
std::shared_ptr<Mantids30::Runtime::Logs::RPCLog> Globals::rpcLog = nullptr;
boost::property_tree::ptree Globals::pConfig;
Mantids30::Runtime::Sensing::ResourceSensing Globals::resourceSensing;
bool Globals::doCreateNewAdminAccount = false;
Mantids30::Server::WebRESTFul::APIServerCore *Globals::webLoginServer = nullptr;

void Globals::setIdentityManager(IdentityManager *value)
{
    identityManager = value;
}

bool Globals::getDoCreateNewAdminAccount()
{
    return doCreateNewAdminAccount;
}

void Globals::setToCreateNewAdminAccount(const bool &newResetAdminPasswd)
{
    doCreateNewAdminAccount = newResetAdminPasswd;
}

LoginDirectoryManager *Globals::getLoginDirManager()
{
    return loginDirManager;
}

void Globals::setLoginDirManager(LoginDirectoryManager *newLoginDirManager)
{
    loginDirManager = newLoginDirManager;
}

Mantids30::Server::WebRESTFul::APIServerCore *Globals::getWebLoginServer()
{
    return webLoginServer;
}

void Globals::setWebLoginServer(Mantids30::Server::WebRESTFul::APIServerCore *newWebLoginServer)
{
    webLoginServer = newWebLoginServer;
}
