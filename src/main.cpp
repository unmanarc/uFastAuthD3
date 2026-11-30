#include <Mantids30/Core/Helpers/file.h>
#include <Mantids30/Core/Memory/a_bool.h>
#include <Mantids30/Network/Sockets/socket_tls.h>
#include <Mantids30/ConfigBuilder/Runtime_Logs/config_builder.h>
#include <Mantids30/Runtime/Service/application.h>
#include <Mantids30/Runtime/Service/program_config.h>

#include "Web/AdminPortal/adminportal_serverimpl.h"
#include "Web/AppSync/appsync_serverimpl.h"
#include "Web/LoginPortal/loginportal_serverimpl.h"
#include "Web/SessionAuthHandler/websessionauthhandler_serverimpl.h"
#include "Web/UserPortal/userportal_serverimpl.h"
/*
#include "RPC1LoginServer2/fastrpcimpl.h"
#include "RPC1LoginServer2/rpc1loginserver2impl.h"
*/
#include "authstorageimpl.h"

#include "config.h"
#include "globals.h"
#include "processrestart.h"

#include <sys/types.h>

#include <cinttypes>
#include <stdexcept>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <boost/property_tree/info_parser.hpp>

using namespace Mantids30;
using namespace Mantids30::Runtime;
using namespace Mantids30::Runtime::Service;
using namespace Mantids30::ConfigBuilder;

class Main : public Application
{
public:
    void _initvars(int, char *[], Arguments::GlobalArguments *globalArguments) override
    {
        // init variables (pre-config):
        globalArguments->setInifiniteWaitAtEnd(true);

        globalArguments->softwareLicense = "SSPLv1 (https://spdx.org/licenses/SSPL-1.0.html)";
        globalArguments->softwareDescription = PROJECT_DESCRIPTION;
        globalArguments->addAuthor({"Aarón Mizrachi", "dev@unmanarc.com"});
        globalArguments->setVersion(atoi(PROJECT_VER_MAJOR), atoi(PROJECT_VER_MINOR), atoi(PROJECT_VER_PATCH), "a");

        globalArguments->addCommandLineOption("Service Options", 'c', "config-dir", "Configuration directory", "/etc/ufastauthd3", Core::Memory::Abstract::Var::Type::STRING);
        globalArguments->addCommandLineOption("Recovery Options", 'r', "createnewadmin", "Create new admin account", "false", Core::Memory::Abstract::Var::Type::BOOL);
    }

    bool _config(int, char *argv[], Arguments::GlobalArguments *globalArguments) override
    {
        // process config:
        std::shared_ptr<Logs::AppLog> initLog = ConfigBuilder::Runtime_Logs::Builder::createInitLog();
        Logs::Mode logMode = Logs::Mode::STANDARD;

        Network::Sockets::Socket_TLS::prepareTLS();

        Globals::setToCreateNewAdminAccount(globalArguments->getCommandLineOptionBooleanValue("createnewadmin"));
        std::string configDir = globalArguments->getCommandLineOptionValue("config-dir")->toString();

        std::string configFile = configDir + "/ufastauthd3.conf";

        initLog->log0(__func__, Logs::LogLevel::INFO, "Loading configuration: %s", (configFile).c_str());

        if (access(configDir.c_str(), R_OK))
        {
            initLog->log0(__func__, Logs::LogLevel::CRITICAL, "Missing configuration dir: %s", configDir.c_str());
            return false;
        }

        //chdir(configDir.c_str());

        bool isConfigFileInsecure = true;
        if (!Core::Helpers::File::isSensitiveConfigPermissionInsecure(configFile, &isConfigFileInsecure))
        {
            initLog->log0(__func__, Logs::LogLevel::WARNING, "The configuration 'ufastauthd3.conf' file is inaccessible, loading defaults...");
        }
        else
        {
            if (isConfigFileInsecure)
            {
                initLog->log0(__func__, Logs::LogLevel::SECURITY_ALERT,
                              "The permissions of the '%s' file are currently not set to 0600. This may leave your API key exposed to potential security threats. To mitigate this risk, "
                              "we are changing the permissions of the file to ensure that your API key remains secure. Please ensure that you take necessary precautions to protect your API key and "
                              "update any affected applications or services as necessary.",
                              configFile.c_str());

                if (Core::Helpers::File::fixSensitiveConfigPermission(configFile))
                {
                    initLog->log0(__func__, Logs::LogLevel::SECURITY_ALERT, "The permissions of the 'ufastauthd3.conf' file has been changed to 0600.");
                }
                else
                {
                    initLog->log0(__func__, Logs::LogLevel::CRITICAL, "The permissions of the 'ufastauthd3.conf' file can't be changed.");
                    return false;
                }
            }

            try
            {
                GlobalSettings::prepare(configFile);
                boost::property_tree::info_parser::read_info(configFile, Globals::pConfig);
                Globals::globalSettings.initialize(configFile, Globals::pConfig);
            }
            catch (const boost::property_tree::info_parser_error &ex)
            {
                initLog->log0(__func__, Logs::LogLevel::CRITICAL, "Unable to read configuration file '%s' (line %lu): %s", configFile.c_str(), static_cast<unsigned long>(ex.line()),
                              ex.what());
                return false;
            }
            catch (const std::exception &ex)
            {
                initLog->log0(__func__, Logs::LogLevel::CRITICAL, "Unexpected error while reading configuration file '%s': %s", configFile.c_str(), ex.what());
                return false;
            }
        }

        Globals::appLog = ConfigBuilder::Runtime_Logs::Builder::createAppLog(Globals::pConfig);
        Globals::rpcLog = ConfigBuilder::Runtime_Logs::Builder::createRPCLog(Globals::pConfig);

        return true;
    }

    int _start(int argc, char *argv[], Arguments::GlobalArguments *globalArguments) override
    {
        std::string configDir = globalArguments->getCommandLineOptionValue("config-dir")->toString();

        // start program.
        LOG_APP->log0(__func__, Logs::LogLevel::INFO, "Starting... (Build date %s %s), PID: %" PRIi32, __DATE__, __TIME__, getpid());
        LOG_APP->log0(__func__, Logs::LogLevel::INFO, "Using config dir: %s", configDir.c_str());

        // TODO: for MySQL/PostgreSQL Authenticator, how reconnect takes place?
        // Initiate the authenticator
        if (!AuthStorageImpl::createAuth())
        {
            _exit(-3);
        }

        // Collect one daemon-wide history before exposing the administration API.
        try
        {
            const auto capacity = Globals::pConfig.get<int64_t>("ResourceMonitor.SamplesPerSeries", 300);
            if (capacity < 1 || capacity > 3000)
            {
                throw std::invalid_argument("ResourceMonitor.SamplesPerSeries must be between 1 and 3000");
            }
            if (Globals::pConfig.get<bool>("ResourceMonitor.Enabled", true))
            {
                Globals::resourceSensing.start(static_cast<size_t>(capacity),
                    {{"3s", std::chrono::seconds(Globals::pConfig.get<int>("ResourceMonitor.FastIntervalSeconds", 3))},
                     {"1m", std::chrono::seconds(Globals::pConfig.get<int>("ResourceMonitor.MinuteIntervalSeconds", 60))},
                     {"60m", std::chrono::seconds(Globals::pConfig.get<int>("ResourceMonitor.HourIntervalSeconds", 3600))}}, "uFastAuthD3");
            }
        }
        catch (const std::exception &error)
        {
            LOG_APP->log0(__func__, Logs::LogLevel::CRITICAL, "Cannot start resource sensing: %s", error.what());
            return -10;
        }

        /*
        // Creates the FastRPC Implementation
        Globals::setFastRPC(new FastRPCImpl); */

        // Dir Web Admin:
        if (!AdminPortal_ServerImpl::createService())
        {
            _exit(-5);
        }

        // Web Login:
        if (!LoginPortal_ServerImpl::createService())
        {
            _exit(-6);
        }

        // Web Login:
        if (!WebSessionAuthHandler_ServerImpl::createService())
        {
            _exit(-7);
        }

        if (!AppSync_ServerImpl::createService())
        {
            _exit(-8);
        }

        // Dir Web User:
        if (!UserPortal_ServerImpl::createService())
        {
            _exit(-9);
        }
        /*// Initiate the RPC Listener
        if (!RPC1LoginServer2Impl::createRPCListenerCAB())
        {
            _exit(-2);
        }
        // Initiate the RPC Listener
        if (!RPC1LoginServer2Impl::createRPCListenerPAB())
        {
            _exit(-4);
        }*/

        LOG_APP->log0(__func__, Logs::LogLevel::INFO, (globalArguments->getDaemonName() + " initialized with PID: %" PRIi32).c_str(), getpid());

        ProcessRestart::configure(Globals::globalSettings, argc, argv, [](const std::string &error) {
            LOG_APP->log0(__func__, Logs::LogLevel::CRITICAL, "Service restart failed: %s", error.c_str());
        });
        return 0;
    }

    /** @brief Interrupt and join the resource sampler during normal shutdown. */
    void _shutdown() override
    {
        Globals::resourceSensing.stop();
    }
};

int main(int argc, char *argv[])
{
    Main *main = new Main;
    return StartApplication(argc, argv, main);
}
