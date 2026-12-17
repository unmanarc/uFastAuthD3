#pragma once
#include <boost/property_tree/ptree.hpp>
#include <string>
#include <string_view>

/** @brief Versioned, UUID-bound PIN records; secret keys are read only from protected files. */
class PinCrypto
{
public:
    /** @brief Apply deployment configuration atomically; unavailable keys fail closed at use. */
    static void configure(const boost::property_tree::ptree &config);
    /** @brief Create the configured active key atomically if missing; reject unsafe existing files. */
    static bool ensureActiveKey();
    /** @brief Validate ASCII digits and slot length bounds; zero bounds select the four-digit default. */
    static bool valid(std::string_view pin, unsigned minimum = 0, unsigned maximum = 0);
    /** @brief Create an opaque record, returning empty on any configuration or crypto failure. */
    static std::string create(std::string_view uuid, std::string_view pin, unsigned minimum = 0, unsigned maximum = 0);
    /** @brief Verify with constant-time comparison; report whether the verified record needs rehashing. */
    static bool verify(std::string_view uuid, std::string_view pin, std::string_view record, bool &needsRehash, unsigned minimum = 0, unsigned maximum = 0);
    /** @brief Return public UI constraints only. */
    static boost::property_tree::ptree publicSettings();
};
