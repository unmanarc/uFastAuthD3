/** @file @brief Validated, restart-applied settings stored separately from deployment configuration. */
#pragma once

#include <boost/json.hpp>
#include <boost/property_tree/ptree.hpp>
#include <functional>
#include <mutex>
#include <string>

/** @brief Serialize administrative changes without mutating the running configuration. */
class GlobalSettings
{
public:
    /** @brief Create the managed include and attach it to the main INFO configuration. */
    static void prepare(const std::string &configFile);
    /** @brief Validate included settings, apply them at startup and capture the active snapshot. */
    void initialize(const std::string &configFile, boost::property_tree::ptree &config);
    /** @brief Return editable schema, saved values, active values and restart status. */
    boost::json::object snapshot() const;
    /** @brief Validate and atomically persist a complete revision-checked update. */
    boost::json::object update(const boost::json::value &input);
    /** @brief Install the process lifecycle callback after startup has completed. */
    void setRestartHandler(std::function<void()> handler);
    /** @brief Queue one restart; return false when unavailable or already queued. */
    bool requestRestart();
    /** @brief Allow another restart attempt when the process could not re-exec. */
    void restartFailed();

private:
    /** @brief Build a snapshot while the caller holds the settings mutex. */
    boost::json::object snapshotLocked() const;
    /** @brief Write only allowlisted settings to the managed INFO subtree. */
    void persist(const boost::json::object &values) const;

    mutable std::mutex m_mutex; ///< Protect saved values, revisions and restart scheduling.
    std::string m_file;
    boost::json::object m_active;
    boost::json::object m_saved;
    uint64_t m_revision = 0;
    std::function<void()> m_restart;
    bool m_restartPending = false;
};
