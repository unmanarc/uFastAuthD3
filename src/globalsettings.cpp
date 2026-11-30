#include "globalsettings.h"

#include <boost/property_tree/info_parser.hpp>
#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <locale>
#include <random>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace GlobalSettingsDetail
{
/** @brief Describe one editable setting; deployment variables are deliberately absent. */
struct Setting
{
    const char *key;
    const char *label;
    const char *group;
    boost::json::value defaultValue;
    int64_t minimum = 0;
    int64_t maximum = 0;
};

/** @brief Keep validation, persistence and the editor on one explicit allowlist. */
static const std::vector<Setting> schema{
    {"LoginPortal.Registration.AllowSelfRegistration", "Allow user registration", "Registration", false},
    {"LoginPortal.Registration.AutoConfirm", "Automatically confirm registered accounts", "Registration", false},
    {"LoginPortal.Registration.AttemptDelaySeconds", "Registration attempt delay (seconds)", "Registration", 10, 1, 60},
    {"LoginPortal.Registration.SessionTimeoutSeconds", "Registration session lifetime (seconds)", "Registration", 300, 120, 900},
    {"UserInfo.DisplayFormat", "User display format", "User information", "{{USERNAME}}"},
    {"ResourceMonitor.Enabled", "Enable resource monitoring", "Resource monitor", true},
    {"ResourceMonitor.SamplesPerSeries", "Samples per resolution", "Resource monitor", 300, 1, 3000},
    {"ResourceMonitor.FastIntervalSeconds", "Fast sampling interval (seconds)", "Resource monitor", 3, 1, 60},
    {"ResourceMonitor.MinuteIntervalSeconds", "Medium sampling interval (seconds)", "Resource monitor", 60, 1, 3600},
    {"ResourceMonitor.HourIntervalSeconds", "Long sampling interval (seconds)", "Resource monitor", 3600, 1, 86400},
    {"LoginPortal.AuthenticationTimeout", "Authentication timeout (seconds)", "Authentication", 300, 30, 3600}
};

/** @brief Read a file completely and distinguish read failures from empty input. */
static std::string readFile(const std::string &path)
{
    std::ifstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot read configuration: " + path);
    }
    std::string result{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    if (file.bad())
    {
        throw std::runtime_error("Cannot read configuration: " + path);
    }
    return result;
}

/** @brief Replace a configuration using a private temporary file in the same directory. */
static void atomicWrite(const std::string &path, const std::string &contents)
{
    std::string temporary = path + ".XXXXXX";
    std::vector<char> name(temporary.begin(), temporary.end());
    name.push_back('\0');
    int fd = mkstemp(name.data());
    if (fd < 0)
    {
        throw std::system_error(errno, std::generic_category(), "Cannot create configuration file");
    }
    try
    {
        size_t offset = 0;
        while (offset < contents.size())
        {
            const auto written = write(fd, contents.data() + offset, contents.size() - offset);
            if (written < 0 && errno == EINTR)
            {
                continue;
            }
            if (written <= 0)
            {
                throw std::system_error(errno, std::generic_category(), "Cannot write configuration");
            }
            offset += static_cast<size_t>(written);
        }
        if (fsync(fd) != 0)
        {
            throw std::system_error(errno, std::generic_category(), "Cannot flush configuration");
        }
        const int closeResult = close(fd);
        fd = -1;
        if (closeResult != 0 || rename(name.data(), path.c_str()) != 0)
        {
            throw std::system_error(errno, std::generic_category(), "Cannot replace configuration");
        }
        // Persist the directory entry as well; the file itself was flushed before rename.
        const int directory = open(std::filesystem::path(path).parent_path().c_str(), O_RDONLY | O_DIRECTORY);
        if (directory >= 0)
        {
            fsync(directory);
            close(directory);
        }
    }
    catch (...)
    {
        if (fd >= 0)
        {
            close(fd);
        }
        unlink(name.data());
        throw;
    }
}

/** @brief Reject type coercion, out-of-range numbers and unsafe/multiline display formats. */
static void validate(const Setting &setting, const boost::json::value &value)
{
    bool valid = false;
    if (setting.defaultValue.is_bool())
    {
        valid = value.is_bool();
    }
    else if (setting.defaultValue.is_string())
    {
        valid = value.is_string() && !value.as_string().empty() && value.as_string().size() <= 512;
        if (valid)
        {
            const auto &text = value.as_string();
            valid = std::none_of(text.begin(), text.end(), [](unsigned char character) {
                // INFO strings are single-line; exclude ASCII control characters without locale folding.
                return std::iscntrl(static_cast<char>(character), std::locale::classic());
            });
        }
    }
    else
    {
        valid = (value.is_int64() || value.is_uint64()) &&
            (!value.is_uint64() || value.as_uint64() <= static_cast<uint64_t>(setting.maximum));
        if (valid)
        {
            const auto number = value.is_int64() ? value.as_int64() : static_cast<int64_t>(value.as_uint64());
            valid = number >= setting.minimum && number <= setting.maximum;
        }
    }
    if (!valid)
    {
        throw std::invalid_argument(std::string("Invalid value for ") + setting.key);
    }
}
} // namespace GlobalSettingsDetail

void GlobalSettings::prepare(const std::string &configFile)
{
    using namespace GlobalSettingsDetail;
    const auto file = (std::filesystem::weakly_canonical(configFile).parent_path() / "global-settings.generated.conf").string();
    auto main = readFile(configFile);
    if (!std::filesystem::exists(file))
    {
        atomicWrite(file, "; Managed by the administration portal.\nGlobalSettings\n{\n}\n");
    }
    std::ostringstream directive;
    directive << "#include " << std::quoted(file);
    // Boost INFO resolves includes against the working directory, so use an absolute path.
    // Replace our marked directive when the deployment directory moves.
    const std::string marker = "; Managed global settings (auto-generated include).\n";
    const auto markerPosition = main.find(marker);
    if (markerPosition != std::string::npos)
    {
        const auto begin = markerPosition + marker.size();
        const auto end = main.find('\n', begin);
        const auto existing = main.substr(begin, end == std::string::npos ? end : end - begin);
        if (existing != directive.str())
        {
            if (existing.compare(0, 9, "#include ") != 0)
            {
                throw std::runtime_error("Malformed managed global settings include");
            }
            main.replace(begin, existing.size(), directive.str());
            atomicWrite(configFile, main);
        }
    }
    else
    {
        main += "\n" + marker + directive.str() + "\n";
        atomicWrite(configFile, main);
    }
}

void GlobalSettings::initialize(const std::string &configFile, boost::property_tree::ptree &config)
{
    using namespace GlobalSettingsDetail;
    std::lock_guard<std::mutex> lock(m_mutex);
    m_file = (std::filesystem::weakly_canonical(configFile).parent_path() / "global-settings.generated.conf").string();
    boost::json::object values;
    for (const auto &setting : schema)
    {
        const auto saved = config.get_child_optional(std::string("GlobalSettings.") + setting.key);
        const auto original = config.get_child_optional(setting.key);
        const auto source = saved ? saved : original;
        boost::json::value value = setting.defaultValue;
        if (source)
        {
            if (value.is_bool())
            {
                value = source->get_value<bool>();
            }
            else if (value.is_string())
            {
                value = source->get_value<std::string>();
            }
            else
            {
                value = source->get_value<int64_t>();
            }
        }
        validate(setting, value);
        values[setting.key] = value;
    }
    persist(values);
    // All runtime consumers retain their immutable startup configuration.
    for (const auto &entry : values)
    {
        const auto &value = entry.value();
        const auto key = std::string(entry.key());
        if (value.is_string())
        {
            config.put(key, std::string(value.as_string()));
        }
        else if (value.is_bool())
        {
            config.put(key, value.as_bool());
        }
        else
        {
            config.put(key, value.as_int64());
        }
    }
    m_active = values;
    m_saved = std::move(values);
    // A new process generation also invalidates editors left open across a restart.
    // Keep revisions below JavaScript's exact integer limit.
    std::random_device random;
    m_revision = ((static_cast<uint64_t>(random()) << 32) | random()) & ((uint64_t{1} << 48) - 1);
}

void GlobalSettings::persist(const boost::json::object &values) const
{
    boost::property_tree::ptree tree;
    for (const auto &entry : values)
    {
        const std::string key = "GlobalSettings." + std::string(entry.key());
        const auto &value = entry.value();
        if (value.is_string())
        {
            tree.put(key, std::string(value.as_string()));
        }
        else if (value.is_bool())
        {
            tree.put(key, value.as_bool());
        }
        else
        {
            tree.put(key, value.is_int64() ? value.as_int64() : static_cast<int64_t>(value.as_uint64()));
        }
    }
    std::ostringstream output;
    output << "; Auto-generated by uFastAuthD3. Edit these settings in the administration portal.\n";
    boost::property_tree::write_info(output, tree);
    if (GlobalSettingsDetail::readFile(m_file) != output.str())
    {
        GlobalSettingsDetail::atomicWrite(m_file, output.str());
    }
}

boost::json::object GlobalSettings::snapshotLocked() const
{
    boost::json::array settings;
    for (const auto &setting : GlobalSettingsDetail::schema)
    {
        settings.push_back(boost::json::object{{"key", setting.key}, {"label", setting.label}, {"group", setting.group},
            {"type", setting.defaultValue.is_bool() ? "boolean" : setting.defaultValue.is_string() ? "string" : "integer"},
            {"minimum", setting.minimum}, {"maximum", setting.maximum}, {"requiresRestart", true},
            {"value", m_saved.at(setting.key)}, {"activeValue", m_active.at(setting.key)}});
    }
    return {{"settings", settings}, {"revision", m_revision}, {"restartRequired", m_saved != m_active},
            {"restartAvailable", static_cast<bool>(m_restart)}, {"restartPending", m_restartPending}};
}

boost::json::object GlobalSettings::snapshot() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return snapshotLocked();
}

boost::json::object GlobalSettings::update(const boost::json::value &input)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_file.empty())
    {
        throw std::runtime_error("Global settings have not been initialized");
    }
    if (!input.is_object() || input.as_object().size() != 2 || !input.as_object().if_contains("revision") ||
        !input.as_object().if_contains("values") || !input.at("values").is_object())
    {
        throw std::invalid_argument("Expected revision and values");
    }
    const auto &revision = input.at("revision");
    if ((!revision.is_int64() && !revision.is_uint64()) || (revision.is_int64() && revision.as_int64() < 0))
    {
        throw std::invalid_argument("Invalid settings revision");
    }
    if ((revision.is_uint64() ? revision.as_uint64() : static_cast<uint64_t>(revision.as_int64())) != m_revision || m_restartPending)
    {
        throw std::logic_error("Settings changed or a restart is pending. Reload before saving");
    }
    const auto &values = input.at("values").as_object();
    if (values.size() != GlobalSettingsDetail::schema.size())
    {
        throw std::invalid_argument("Supply all global settings; unknown settings are not allowed");
    }
    for (const auto &setting : GlobalSettingsDetail::schema)
    {
        const auto value = values.if_contains(setting.key);
        if (!value)
        {
            throw std::invalid_argument(std::string("Missing setting: ") + setting.key);
        }
        GlobalSettingsDetail::validate(setting, *value);
    }
    persist(values);
    m_saved = values;
    ++m_revision;
    return snapshotLocked();
}

void GlobalSettings::setRestartHandler(std::function<void()> handler)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_restart = std::move(handler);
}

bool GlobalSettings::requestRestart()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_restart || m_restartPending)
    {
        return false;
    }
    m_restart();
    m_restartPending = true;
    return true;
}

void GlobalSettings::restartFailed()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_restartPending = false;
}
