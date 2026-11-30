/** @file @brief Delayed process replacement for administrative restart requests. */
#pragma once
#include "globalsettings.h"

/** @brief Restart the current Linux executable without inheriting internal descriptors. */
class ProcessRestart
{
public:
    /** @brief Install a restart callback preserving launch arguments and reporting exec failures. */
    static void configure(GlobalSettings &settings, int argc, char *argv[],
                          std::function<void(const std::string &)> onError);
};
