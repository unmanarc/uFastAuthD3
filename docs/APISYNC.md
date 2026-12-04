# APISync client library

APISync belongs to uFastAuthD3. It is no longer part of libMantids30.
Install `uFastAuthD3-apisync` for the versioned shared library and
`uFastAuthD3-apisync-devel` for headers, the linker symlink and pkg-config metadata.
Neither client package requires the daemon package.

Consumers must replace:

| Previous | Current |
| --- | --- |
| `Mantids30/Client/APISync/apisync.h` | `uFastAuthD3/APISync/apisync.h` |
| `Mantids30::Client::APISync` | `uFastAuthD3::APISync` |
| `Mantids30_Client_APISync` | `uFastAuthD3_APISync` |

```cmake
find_package(PkgConfig REQUIRED)
pkg_check_modules(APISYNC REQUIRED IMPORTED_TARGET uFastAuthD3_APISync)
target_link_libraries(my_application PRIVATE PkgConfig::APISYNC)
```

All existing active helpers are available: `performAPISynchronizationRequest`,
`updateAccessControlContext`, `getApplicationJWTConfig`, and
`getApplicationJWTValidationKey`, including the credential-map overloads.
`updateApplicationBranding` sends icon/logo patches without changing permissions;
see [Application branding](APPLICATION-BRANDING.md) for limits and examples.
`loadPNG(log, path, maxBytes)` and `loadJPG(log, path, maxBytes)` read local images,
check their container format and return base64 data URLs with the matching MIME
type. File, size or format failures log a warning and return `std::nullopt`.
Successful requests return the server JSON (possibly an empty object); failed
HTTP/transport requests return JSON null. Logger and parameter pointers must be
non-null. Credentials use `APP` in the query string and `APIKEY` in the JSON body.

## JWT configuration

Mantids30 configuration builders load local JWT keys and have no dependency on
APISync; they do not interpret `UseAPISync`. The overlay `uFastAuthD3::ConfigBuilder::DataFormat_JWT::Builder`, shipped
in the APISync library, selects the source through `<configClassName>.UseAPISync`:

| Setting | Validator | Signer |
| --- | --- | --- |
| Missing or `false` | Delegate to the normal Mantids30 builder | Delegate to the normal Mantids30 builder |
| `true` | Download the algorithm and validation key through APISync | Return nullptr; remote signing is unsupported |

Local mode uses the normal `Algorithm`, `HMACSecretFile`, `PrivateKeyFile`,
`PublicKeyFile`, `CreateIfNotPresent`, and `CreateRSASize` settings. Remote mode
requires an `APISync` block with `APISyncHost` and credentials under `APP` and
`APIKEY` in the variables map. Missing configuration, authentication errors and
synchronization failures return nullptr without falling back to local keys.

Create the web engine with `REST_ENGINE_NOCONFIG_JWT`, then assign the overlay's
validator before starting the engine. The same call supports both local and
remote mode:

```cpp
#include <uFastAuthD3/ConfigBuilder/DataFormat_JWT/config_builder.h>

using JWTBuilder = uFastAuthD3::ConfigBuilder::DataFormat_JWT::Builder;
auto validator = JWTBuilder::createJWTValidator(
    log, webConfig, "JWT", {{"APP", appName}, {"APIKEY", apiKey}});
if (!validator)
{
    return EXIT_FAILURE;
}
engine->config.jwtValidator = validator;
```

Example remote configuration (set `JWT.UseAPISync` to false to use local keys):

```ini
JWT
{
    UseAPISync true
    Algorithm HS256
    HMACSecretFile "jwt/local.key"
    CreateIfNotPresent false
}
APISync
{
    APISyncHost "login.localhost"
    APISyncPort 7081
    UseTLS true
}
```

For local signing, call `JWTBuilder::createJWTSigner(log, webConfig, "JWT")`.
The overlay also provides the normal explicit-key validator overload:
`JWTBuilder::createJWTValidator(log, algorithm, key)`. The lower-level
`uFastAuthD3::APISync::createJWTValidator` helper remains available for callers
that already have an `APISyncParameters` instance.

The property tree accepts `APISyncHost`, `APISyncPort` (7081), `UseTLS` (true),
`TLS.CheckTLSPeer` (true), `TLS.UsePrivateCA` (false), and `TLS.PrivateCAPath`.

## Build and packaging

Build only the client, without the daemon or SQLite dependency:

```sh
cmake -S . -B /home/user/Devel/builds/uFastAuthD3/apisync \
    -DCMAKE_PREFIX_PATH=/home/user/Devel/ROOT \
    -DCMAKE_INSTALL_PREFIX=/home/user/Devel/ROOT \
    -DUFASTAUTHD3_BUILD_SERVER=OFF
cmake --build /home/user/Devel/builds/uFastAuthD3/apisync
```

The default build includes both the daemon and shared client. Enable
`UFASTAUTHD3_BUILD_TESTS` to run the client HTTP fixture and, when building the
daemon, the server security regressions. CMake installation components
`apisync` and `apisync-devel` separate runtime and development files.
`rpm/build.spec` produces the daemon plus both client RPMs. Upgrade/rebuild
libMantids30 first so its JWT and web configuration builders no longer link the
removed `Mantids30_Client_APISync` library.
