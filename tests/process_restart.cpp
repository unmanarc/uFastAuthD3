/** @file @brief Exercise the actual delayed re-exec in an isolated test process. */
#include "processrestart.h"
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fcntl.h>
#include <iostream>
#include <thread>
#include <unistd.h>

/** @brief Verify PID, arguments, working directory and descriptor isolation across exec. */
int main(int argc, char *argv[])
{
    if (argc > 1 && std::string(argv[1]) == "--createnewadmin=false")
    {
        const char *pid = getenv("UFASTAUTHD3_RESTART_TEST_PID");
        const char *cwd = getenv("UFASTAUTHD3_RESTART_TEST_CWD");
        if (!pid || !cwd || std::to_string(getpid()) != pid || std::filesystem::current_path() != cwd ||
            argc != 3 || std::string(argv[2]) != "--restart-probe" || fcntl(200, F_GETFD) != -1 || errno != EBADF)
        {
            std::cerr << "Restart did not preserve process context or leaked an internal descriptor\n";
            return 1;
        }
        std::cout << "PASS: delayed re-exec preserves PID, arguments, environment and cwd; internal descriptors close\n";
        return 0;
    }
    const int source = open("/dev/null", O_RDONLY);
    if (source < 0 || dup2(source, 200) < 0)
    {
        return 1;
    }
    close(source);
    setenv("UFASTAUTHD3_RESTART_TEST_PID", std::to_string(getpid()).c_str(), 1);
    setenv("UFASTAUTHD3_RESTART_TEST_CWD", std::filesystem::current_path().c_str(), 1);
    GlobalSettings settings;
    ProcessRestart::configure(settings, argc, argv, [](const std::string &error) {
        std::cerr << "Restart failed: " << error << '\n';
    });
    if (!settings.requestRestart() || settings.requestRestart())
    {
        return 1;
    }
    std::this_thread::sleep_for(std::chrono::seconds(5));
    std::cerr << "Restart did not replace the test process\n";
    return 1;
}
