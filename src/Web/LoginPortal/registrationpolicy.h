/** @file @brief Server-side enforcement of registration password strength rules. */
#pragma once

#include <boost/json.hpp>
#include <string>
#include <vector>

namespace RegistrationPolicy
{
/** @brief Check the configured strength rules using UTF-16 lengths and ASCII character classes. */
bool validPassword(const std::string &password, const boost::json::value &rules, const std::vector<std::string> &logins);
}
