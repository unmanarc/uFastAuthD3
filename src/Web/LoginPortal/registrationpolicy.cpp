#include "registrationpolicy.h"

#include <Mantids30/DataFormat/JSON/json.h>
#include <boost/algorithm/string.hpp>
#include <algorithm>
#include <codecvt>
#include <locale>
#include <map>
#include <set>

namespace RegistrationPolicy
{
bool validPassword(const std::string &password, const boost::json::value &rules, const std::vector<std::string> &logins)
{
    using namespace Mantids30::DataFormat;
    if (password.empty() || password.size() > 4096)
    {
        return false;
    }
    if (!JSON::ASBOOL(rules, "enabled", false))
    {
        return true;
    }
    std::u16string text;
    try
    {
        // Match the browser's length and repetition semantics for non-ASCII passwords.
        text = std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t>{}.from_bytes(password);
    }
    catch (const std::range_error &)
    {
        return false;
    }
    const auto number = [&rules](const char *key) { return JSON::ASUINT64(rules, key, 0); };
    const auto enabled = [&rules](const char *key) { return JSON::ASBOOL(rules, key, false); };
    if (text.size() < number("minLength") || (number("maxLength") && text.size() > number("maxLength")))
    {
        return false;
    }
    const auto &ctype = std::use_facet<std::ctype<char>>(std::locale::classic());
    const auto countClass = [&password, &ctype](std::ctype_base::mask mask) {
        return static_cast<uint64_t>(std::count_if(password.begin(), password.end(), [&ctype, mask](char c) { return ctype.is(mask, c); }));
    };
    if ((enabled("requireUppercase") && countClass(std::ctype_base::upper) < number("minUppercase")) ||
        (enabled("requireLowercase") && countClass(std::ctype_base::lower) < number("minLowercase")) ||
        (enabled("requireDigits") && countClass(std::ctype_base::digit) < number("minDigits")))
    {
        return false;
    }
    const std::string special(JSON::ASSTRING(rules, "specialCharacters", ""));
    if (enabled("requireSpecial") && !special.empty() &&
        static_cast<uint64_t>(std::count_if(password.begin(), password.end(), [&special](char c) { return special.find(c) != std::string::npos; })) < number("minSpecial"))
    {
        return false;
    }
    std::map<char16_t, size_t> frequency;
    size_t run = 0;
    char16_t previous = 0;
    for (char16_t c : text)
    {
        ++frequency[c];
        run = run && c == previous ? run + 1 : 1;
        previous = c;
        if (number("maxConsecutiveChars") && run > number("maxConsecutiveChars"))
        {
            return false;
        }
    }
    if (frequency.size() < number("minUniqueChars"))
    {
        return false;
    }
    const uint64_t percentage = number("maxSameCharPercentage");
    if (percentage && percentage < 100 && std::any_of(frequency.begin(), frequency.end(), [&text, percentage](const auto &entry) {
        return entry.second * 100 > percentage * text.size();
    }))
    {
        return false;
    }
    const std::string lower = boost::algorithm::to_lower_copy(password, std::locale::classic());
    const auto sequenceLength = number("maxSequentialCount");
    if (enabled("disallowSequential") && sequenceLength && sequenceLength <= lower.size())
    {
        // Detect adjacent ascending or descending character codes, as in the existing editor.
        for (size_t start = 0; start + sequenceLength <= lower.size(); ++start)
        {
            const auto begin = lower.begin() + start;
            const auto end = begin + sequenceLength;
            const bool ascending = std::adjacent_find(begin, end, [](unsigned char a, unsigned char b) { return b != a + 1; }) == end;
            const bool descending = std::adjacent_find(begin, end, [](unsigned char a, unsigned char b) { return b + 1 != a; }) == end;
            if (ascending || descending)
            {
                return false;
            }
        }
    }
    if (enabled("disallowUsername") && std::any_of(logins.begin(), logins.end(), [&lower](const auto &login) {
        return !login.empty() && lower.find(boost::algorithm::to_lower_copy(login, std::locale::classic())) != std::string::npos;
    }))
    {
        return false;
    }
    // Keep this vocabulary aligned with global/local/js/credentials.js.
    static const std::set<std::string> common{
        "password", "123456", "123456789", "12345678", "12345", "qwerty", "abc123", "monkey", "1234567", "letmein",
        "trustno1", "dragon", "baseball", "iloveyou", "master", "sunshine", "ashley", "bailey", "shadow", "123123",
        "654321", "superman", "qazwsx", "michael", "football", "password1", "password123", "1234", "1234567890", "111111",
        "12345678910", "000000", "123456789a", "admin", "admin123", "welcome", "welcome1", "login", "passw0rd", "starwars",
        "solo", "mustang", "matrix", "princess", "flower", "hannah", "amateur", "jordan", "hunter", "freedom",
        "computer", "batman", "pepper", "whatever", "summer", "corvette", "jessica", "hardcore", "ginger", "secret",
        "test", "test123", "guest", "changeme", "please"};
    return !enabled("disallowCommonPasswords") || common.count(lower) == 0;
}
}
