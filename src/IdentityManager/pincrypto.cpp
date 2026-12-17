#include "pincrypto.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/kdf.h>
#include <openssl/params.h>
#endif
#include <boost/json.hpp>
#include <algorithm>
#include <array>
#include <fstream>
#include <filesystem>
#include <cerrno>
#include <mutex>
#include <sys/stat.h>
#ifndef WIN32
#include <unistd.h>
#include <fcntl.h>
#else
#include <windows.h>
#endif

namespace PINInternal
{
std::mutex mutex;
boost::property_tree::ptree settings;
/** @brief Erase temporary bytes on every return path. */
struct Bytes
{
    std::string value;
    ~Bytes() { OPENSSL_cleanse(value.data(), value.size()); }
};
/** @brief Snapshot immutable settings for one crypto operation. */
boost::property_tree::ptree snapshot()
{
    std::lock_guard<std::mutex> lock(mutex);
    return settings;
}
/** @brief Enforce bounded, supported Argon2 costs, including records read from the database. */
bool costs(uint32_t memory, uint32_t iterations, uint32_t lanes)
{
    return memory >= 19456 && memory <= 262144 && iterations >= 2 && iterations <= 10 && lanes >= 1 && lanes <= 16;
}
/** @brief Restrict key identifiers to safe property-tree path components. */
bool validKeyID(std::string_view id)
{
    return !id.empty() && id.size() <= 32 && std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return std::string_view("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-").find(c) != std::string_view::npos;
    });
}
/** @brief Create missing parent directories privately without changing existing directory permissions. */
bool createKeyDirectory(const std::filesystem::path &path)
{
    if (path.empty())
    {
        return true;
    }
    std::error_code error;
    if (std::filesystem::is_directory(path, error))
    {
        return true;
    }
    if (path == path.parent_path() || !createKeyDirectory(path.parent_path()))
    {
        return false;
    }
#ifndef WIN32
    return mkdir(path.c_str(), 0700) == 0 || (errno == EEXIST && std::filesystem::is_directory(path, error));
#else
    return CreateDirectoryA(path.string().c_str(), nullptr) != 0 ||
        (GetLastError() == ERROR_ALREADY_EXISTS && std::filesystem::is_directory(path, error));
#endif
}
/** @brief Load exactly 256 bits, rejecting unprotected files and unsafe key identifiers. */
bool key(const boost::property_tree::ptree &config, const std::string &id, Bytes &secret)
{
    if (!config.get<bool>("configurationValid", true) || !validKeyID(id))
    {
        return false;
    }
    const auto path = config.get<std::string>("keys." + id, "");
    secret.value.resize(32);
#ifndef WIN32
    // Inspect and read the same descriptor; never follow a final-component symlink.
    const int descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0)
    {
        return false;
    }
    struct stat info{};
    const bool protectedFile = fstat(descriptor, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 32 &&
        (info.st_mode & 0077) == 0 && (info.st_uid == 0 || info.st_uid == geteuid());
    const bool loaded = protectedFile && read(descriptor, secret.value.data(), 32) == 32;
    close(descriptor);
    return loaded;
#else
    // Windows deployments must restrict the file and parent directory ACL to the service account.
    std::ifstream file(path, std::ios::binary);
    return static_cast<bool>(file.read(secret.value.data(), 32)) && file.peek() == std::char_traits<char>::eof();
#endif
}
/** @brief Encode each field with a network-order 32-bit byte length, including embedded NULs. */
void field(Bytes &message, std::string_view value)
{
    const uint32_t length = static_cast<uint32_t>(value.size());
    for (int shift = 24; shift >= 0; shift -= 8)
    {
        message.value.push_back(static_cast<char>((length >> shift) & 255));
    }
    message.value.append(value);
}
/** @brief HMAC then Argon2id through OpenSSL; older providers fail closed without affecting other slots. */
bool derive(const boost::property_tree::ptree &config, const std::string &id, std::string_view uuid,
            std::string_view pin, std::string_view salt, uint32_t memory, uint32_t iterations, uint32_t lanes, Bytes &output)
{
    Bytes secret, message, derived;
    if (uuid.empty() || uuid.size() > 128 || salt.size() != 32 || !costs(memory, iterations, lanes) || !key(config, id, secret))
    {
        return false;
    }
    message.value.reserve(16 + std::string_view("ufastauthd3:PIN:v1").size() + uuid.size() + salt.size() + pin.size());
    field(message, "ufastauthd3:PIN:v1");
    field(message, uuid);
    field(message, salt);
    field(message, pin);
    derived.value.resize(32);
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), secret.value.data(), 32, reinterpret_cast<const unsigned char *>(message.value.data()),
              message.value.size(), reinterpret_cast<unsigned char *>(derived.value.data()), &size) || size != 32)
    {
        return false;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_KDF *algorithm = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
    EVP_KDF_CTX *context = algorithm ? EVP_KDF_CTX_new(algorithm) : nullptr;
    EVP_KDF_free(algorithm);
    if (!context)
    {
        return false;
    }
    uint32_t version = 0x13, threads = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("pass", derived.value.data(), 32),
        OSSL_PARAM_construct_octet_string("salt", const_cast<char *>(salt.data()), 32),
        OSSL_PARAM_construct_uint32("memcost", &memory), OSSL_PARAM_construct_uint32("iter", &iterations),
        OSSL_PARAM_construct_uint32("lanes", &lanes), OSSL_PARAM_construct_uint32("threads", &threads),
        OSSL_PARAM_construct_uint32("version", &version), OSSL_PARAM_construct_end()};
    output.value.resize(32);
    const bool ok = EVP_KDF_derive(context, reinterpret_cast<unsigned char *>(output.value.data()), 32, params) == 1;
    EVP_KDF_CTX_free(context);
    return ok;
#else
    return false;
#endif
}
/** @brief Encode binary public record fields without changing their byte values. */
std::string hex(std::string_view value)
{
    std::string result;
    for (unsigned char c : value)
    {
        result.push_back("0123456789abcdef"[c >> 4]);
        result.push_back("0123456789abcdef"[c & 15]);
    }
    return result;
}
/** @brief Decode exactly 32 bytes and reject noncanonical encodings. */
std::string unhex(std::string_view value)
{
    if (value.size() != 64)
    {
        return {};
    }
    std::string result;
    for (size_t i = 0; i < value.size(); i += 2)
    {
        const auto a = std::string_view("0123456789abcdef").find(value[i]);
        const auto b = std::string_view("0123456789abcdef").find(value[i + 1]);
        if (a == std::string_view::npos || b == std::string_view::npos)
        {
            return {};
        }
        result.push_back(static_cast<char>(a * 16 + b));
    }
    return result;
}
}

void PinCrypto::configure(const boost::property_tree::ptree &config)
{
    std::lock_guard<std::mutex> lock(PINInternal::mutex);
    auto normalized = config;
    bool valid = true;
    for (const auto &entry : {std::pair<const char *, unsigned>{"memoryKiB", 65536}, {"iterations", 3}, {"parallelism", 1}})
    {
        const auto value = config.get_optional<unsigned>(entry.first);
        if (config.get_child_optional(entry.first) && !value)
        {
            valid = false;
        }
        normalized.put(entry.first, value.value_or(entry.second));
    }
    const auto scrambled = config.get_optional<bool>("scrambledKeypad");
    if (config.get_child_optional("scrambledKeypad") && !scrambled)
    {
        valid = false;
    }
    normalized.put("scrambledKeypad", scrambled.value_or(true));
    valid = valid && PINInternal::costs(normalized.get<unsigned>("memoryKiB"), normalized.get<unsigned>("iterations"), normalized.get<unsigned>("parallelism"));
    normalized.put("configurationValid", valid);
    PINInternal::settings = normalized;
}
bool PinCrypto::ensureActiveKey()
{
    const auto config = PINInternal::snapshot();
    const auto id = config.get<std::string>("activeKeyId", "");
    if (!config.get<bool>("configurationValid", true) || !PINInternal::validKeyID(id))
    {
        return false;
    }
    const std::filesystem::path path(config.get<std::string>("keys." + id, ""));
    if (path.empty())
    {
        return false;
    }
    PINInternal::Bytes secret;
    if (PINInternal::key(config, id, secret))
    {
        return true;
    }
    // Invalid existing files are never repaired or replaced with a different key.
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (std::filesystem::exists(status))
    {
        return PINInternal::key(config, id, secret);
    }
    if ((error && error != std::errc::no_such_file_or_directory) ||
        !PINInternal::createKeyDirectory(path.parent_path()))
    {
        return false;
    }
    secret.value.resize(32);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(secret.value.data()), 32) != 1)
    {
        return false;
    }
#ifndef WIN32
    // Publish a fully written, synced file with a no-replacement hard link. This also
    // handles simultaneous daemon starts: only one complete key becomes visible.
    std::string temporary = path.string() + ".tmp.XXXXXX";
    const int descriptor = mkstemp(temporary.data());
    if (descriptor < 0)
    {
        return false;
    }
    bool written = fchmod(descriptor, 0600) == 0 && fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0;
    size_t offset = 0;
    while (written && offset < secret.value.size())
    {
        const auto count = write(descriptor, secret.value.data() + offset, secret.value.size() - offset);
        if (count > 0)
        {
            offset += static_cast<size_t>(count);
        }
        else if (count < 0 && errno == EINTR)
        {
            continue;
        }
        else
        {
            written = false;
        }
    }
    written = written && fsync(descriptor) == 0;
    if (close(descriptor) != 0)
    {
        written = false;
    }
    bool published = false;
    if (written)
    {
        published = link(temporary.c_str(), path.c_str()) == 0 || errno == EEXIST;
    }
    unlink(temporary.c_str());
    if (!published)
    {
        return false;
    }
#else
    // Inherit the protected key directory's ACL, and rename without replacement.
    std::array<unsigned char, 16> suffix{};
    if (RAND_bytes(suffix.data(), suffix.size()) != 1)
    {
        return false;
    }
    const std::string temporary = path.string() + ".tmp." + PINInternal::hex(
        std::string_view(reinterpret_cast<const char *>(suffix.data()), suffix.size()));
    HANDLE file = CreateFileA(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    DWORD count = 0;
    bool written = WriteFile(file, secret.value.data(), 32, &count, nullptr) && count == 32 && FlushFileBuffers(file);
    written = CloseHandle(file) && written;
    bool published = false;
    if (written)
    {
        published = MoveFileExA(temporary.c_str(), path.string().c_str(), MOVEFILE_WRITE_THROUGH) != 0 ||
            GetLastError() == ERROR_ALREADY_EXISTS || GetLastError() == ERROR_FILE_EXISTS;
    }
    DeleteFileA(temporary.c_str());
    if (!published)
    {
        return false;
    }
#endif
    return PINInternal::key(config, id, secret);
}
bool PinCrypto::valid(std::string_view pin, unsigned minimum, unsigned maximum)
{
    minimum = minimum == 0 ? 4 : minimum;
    maximum = maximum == 0 ? 4 : maximum;
    return minimum >= 4 && maximum >= minimum && maximum <= 128 && pin.size() >= minimum && pin.size() <= maximum &&
        std::all_of(pin.begin(), pin.end(), [](unsigned char c) { return std::string_view("0123456789").find(c) != std::string_view::npos; });
}
std::string PinCrypto::create(std::string_view uuid, std::string_view pin, unsigned minimum, unsigned maximum)
{
    const auto config = PINInternal::snapshot();
    const auto id = config.get<std::string>("activeKeyId", "");
    const auto memory = config.get<uint32_t>("memoryKiB", 65536), iterations = config.get<uint32_t>("iterations", 3), lanes = config.get<uint32_t>("parallelism", 1);
    PINInternal::Bytes salt, hash;
    salt.value.resize(32);
    if (!valid(pin, minimum, maximum) || RAND_bytes(reinterpret_cast<unsigned char *>(salt.value.data()), 32) != 1 ||
        !PINInternal::derive(config, id, uuid, pin, salt.value, memory, iterations, lanes, hash))
    {
        return {};
    }
    return boost::json::serialize(boost::json::object{{"v", 1}, {"key", id}, {"m", memory}, {"t", iterations}, {"p", lanes},
        {"salt", PINInternal::hex(salt.value)}, {"hash", PINInternal::hex(hash.value)}});
}
bool PinCrypto::verify(std::string_view uuid, std::string_view pin, std::string_view record, bool &needsRehash, unsigned minimum, unsigned maximum)
{
    needsRehash = false;
    if (!valid(pin, minimum, maximum) || record.size() > 512)
    {
        return false;
    }
    boost::system::error_code error;
    const auto parsed = boost::json::parse(record, error);
    if (error || !parsed.is_object())
    {
        return false;
    }
    const auto &object = parsed.as_object();
    // Types are checked before conversion; malformed database rows never throw.
    for (const auto name : {"v", "m", "t", "p"})
    {
        const auto *value = object.if_contains(name);
        if (!value || !value->is_int64() || value->as_int64() < 0 || value->as_int64() > UINT32_MAX)
        {
            return false;
        }
    }
    for (const auto name : {"key", "salt", "hash"})
    {
        const auto *value = object.if_contains(name);
        if (!value || !value->is_string())
        {
            return false;
        }
    }
    if (object.at("v").as_int64() != 1)
    {
        return false;
    }
    const std::string id(object.at("key").as_string());
    const auto salt = PINInternal::unhex(object.at("salt").as_string());
    PINInternal::Bytes expected, actual;
    expected.value = PINInternal::unhex(object.at("hash").as_string());
    const auto config = PINInternal::snapshot();
    const uint32_t memory = object.at("m").as_int64(), iterations = object.at("t").as_int64(), lanes = object.at("p").as_int64();
    if (expected.value.size() != 32 || !PINInternal::derive(config, id, uuid, pin, salt, memory, iterations, lanes, actual) ||
        CRYPTO_memcmp(expected.value.data(), actual.value.data(), 32) != 0)
    {
        return false;
    }
    needsRehash = id != config.get<std::string>("activeKeyId", "") || memory != config.get<uint32_t>("memoryKiB", 65536) ||
        iterations != config.get<uint32_t>("iterations", 3) || lanes != config.get<uint32_t>("parallelism", 1);
    return true;
}
boost::property_tree::ptree PinCrypto::publicSettings()
{
    const auto config = PINInternal::snapshot();
    boost::property_tree::ptree result;
    result.put("minLength", 4);
    result.put("maxLength", 4);
    result.put("scrambledKeypad", config.get<bool>("scrambledKeypad", true));
    return result;
}
