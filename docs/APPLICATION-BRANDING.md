# Application icons and logos

Edit an application under **Applications → Edit → Branding**. Choose
an image, preview it, then select **Save images**. Removing an image also requires
saving. Image changes are saved independently from application security settings.

Icons appear in the administration application directory, account application
access lists, the application editor, and user application cards. The login page
uses the icon as its favicon and displays the application logo when present.
Absent or unreadable images fall back to the normal application symbol or a
hidden application logo.

Supported uploads are PNG, JPEG and WebP. Icons are limited to 64 KiB and logos to
256 KiB, measured before base64 encoding. SVG and remote image URLs are rejected.
The server checks base64 encoding, image signatures and the declared MIME type.
Images use the existing `iam.applications.appIcon` and `appLogo` BLOB columns;
removal stores SQL `NULL`. No schema migration is needed.

## API contract

Branding is an object containing either or both fields:

```json
{
  "icon": "data:image/png;base64,...",
  "logo": null
}
```

| Field value | Effect |
| --- | --- |
| Omitted | Preserve the current image |
| `null` | Remove the image |
| Raster base64 data URL | Replace the image |

`branding: {}` is a no-op; `branding: null`, unknown keys, empty strings and
invalid images return HTTP 400. Both fields are validated before either changes.
The last successful write to each supplied field wins, whether from an
administrator or AppSync.

The admin API accepts `PATCH /api/v1/updateApplicationBranding` with
`{"appName":"MY_APP","branding":{...}}`, requires `APP_MODIFY`, and returns the
complete branding object. `getApplicationInfo` includes `branding`. Public login
data includes only the public images under `app.branding`; it does not expose
private application settings. Directory and account lists return `icon` only.

## Synchronize at application startup

After enabling the application's synchronization service, send its images at
each startup using either AppSync endpoint:

- `POST /api/v1/updateApplicationBranding?APP=MY_APP` updates images only.
- `POST /api/v1/updateAccessControlContext?APP=MY_APP` accepts an optional
  `branding` object alongside the existing `scopes`, `roles` and `activities`.
  Continue sending the complete access control context to this endpoint.

Both require the application's own `APIKEY` in the JSON body. A mismatched key or
disabled synchronization cannot update images. Existing clients that omit
`branding` preserve images uploaded manually.

The existing Mantids30 generic synchronization helper can send branding without
updating the client library. Call it during your application's initialization:

```cpp
#include <Mantids30/Client/APISync/apisync.h>
#include <Mantids30/Core/Helpers/encoders.h>

// Read the icon/logo files as binary strings using your application's file loader.
const boost::json::object branding{
    {"icon", "data:image/png;base64," +
        Mantids30::Core::Helpers::Encoders::encodeToBase64(iconBytes)},
    {"logo", "data:image/png;base64," +
        Mantids30::Core::Helpers::Encoders::encodeToBase64(logoBytes)}
};
const auto result = Mantids30::Client::APISync::performAPISynchronizationRequest(
    log, &syncParameters, "updateApplicationBranding",
    boost::json::object{{"branding", branding}}, appName, apiKey);
// Handle synchronization failure using your application's startup error policy.
```

Use the matching MIME type for JPEG/WebP files. To clear a logo on every startup,
send `"logo": null`; omit it to leave the administrator's logo in place.
