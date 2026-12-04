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
each startup using `POST /api/v1/updateApplicationBranding?APP=MY_APP`.
This endpoint requires the application's own `APIKEY` in the JSON body. A
mismatched key or disabled synchronization cannot update images.

`updateAccessControlContext` synchronizes only scopes, roles and activities;
it does not read or modify branding. Applications that do not call
`updateApplicationBranding` preserve images uploaded manually.

Install `uFastAuthD3-apisync-devel` and link against the `uFastAuthD3_APISync`
pkg-config module. Call the dedicated helper during application initialization:

```cpp
#include <uFastAuthD3/APISync/apisync.h>

// Omit unavailable images to preserve their existing remote values.
boost::json::object branding;
if (const auto icon = uFastAuthD3::APISync::loadPNG(log, "icon.png", 64 * 1024))
{
    branding["icon"] = *icon;
}
if (const auto logo = uFastAuthD3::APISync::loadJPG(log, "logo.jpg", 256 * 1024))
{
    branding["logo"] = *logo;
}
const auto result = uFastAuthD3::APISync::updateApplicationBranding(
    log, &syncParameters, appName, apiKey, branding);
if (result.is_null())
{
    // Apply the application's startup failure policy.
}
```

The loaders inspect PNG/JPEG containers, preserve the original bytes and produce
the matching MIME type regardless of the filename extension. They return
`std::nullopt` with a warning for unreadable, empty, oversized or malformed files,
including files whose actual format differs from the selected loader. No pixel
decoding, conversion or resizing is performed. Use `loadPNG` for PNG logos too.
For WebP files, supply an `image/webp` base64 data URL. To clear a logo on every startup,
send `"logo": null`; omit it to leave the administrator's logo in place.
