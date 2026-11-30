#include "processrestart.h"
#include <chrono>
#include <linux/close_range.h>
#include <sys/syscall.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

void ProcessRestart::configure(GlobalSettings &settings, int argc, char *argv[],
                               std::function<void(const std::string &)> onError)
{
    std::vector<std::string> arguments(argv, argv + argc);
    // The argument parser uses the first occurrence. Recovery must never repeat after restart.
    if (arguments.size() < 2 || arguments[1] != "--createnewadmin=false")
    {
        arguments.insert(arguments.begin() + 1, "--createnewadmin=false");
    }
    settings.setRestartHandler([&settings, arguments, onError] {
        std::thread([&settings, arguments, onError] {
            // Leave time for the administrative API response to reach the browser.
            std::this_thread::sleep_for(std::chrono::seconds(2));
            std::vector<char *> pointers;
            for (const auto &argument : arguments)
            {
                pointers.push_back(const_cast<char *>(argument.c_str()));
            }
            pointers.push_back(nullptr);
            // A private descriptor table prevents concurrent accepts from leaking sockets into exec.
            // CLOEXEC leaves the running service intact if exec fails.
            if (syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) == 0)
            {
                execv("/proc/self/exe", pointers.data());
            }
            const auto message = std::error_code(errno, std::generic_category()).message();
            settings.restartFailed();
            onError(message);
        }).detach();
    });
}
