# Account profile images

Database initialization installs the optional, user-editable `PROFILE_IMAGE` field with type `IMAGE`. Existing definitions and policies are preserved on restart. Other image fields can be created in the administrator's Account fields page.

Upload policy is stored in `jsonExtendedAttribs`, exposed as `extendedAttributes.image` on definitions and `extendedAttribs.image` on field values:

```json
{
  "image": {
    "maxBytes": 2097152,
    "mimeTypes": ["image/jpeg", "image/png", "image/gif"],
    "maxWidth": 4096,
    "maxHeight": 4096
  },
  "security": {"canUserEdit": true, "canUserView": true},
  "visibility": {"includeInToken": false, "includeInAPISync": false}
}
```

Every image definition must explicitly provide these image properties. Administrators may lower the byte or dimension limits or restrict the allowed types. Limits must be positive integers within the defaults above; unknown or empty MIME lists are rejected. Image fields cannot be unique or login identifiers.

The default 2 MiB upload limit and JPEG, PNG, GIF types follow [X's profile photo guidance](https://help.x.com/en/managing-your-account/common-issues-when-uploading-profile-photo). Its 400×400 dimensions are a recommendation, not an input requirement. The 4096-pixel input ceiling is an additional local resource limit. Animated GIFs are rejected.

The existing authenticated field-update endpoints accept canonical base64 data URLs as image values. Empty values remove the image. Server-side validation checks canonical base64, file size, declared MIME type, container signatures, bounded block/segment lengths and declared dimensions before accepting a value. PNG chunk CRCs are checked; animation containers are rejected. JPEG support covers baseline and progressive 8-bit frames. Every submitted image is validated against the current `extendedAttributes.image` policy before any field values are changed in the database. A noncompliant image is rejected; it is never resized, converted, stripped of metadata or normalized to make it fit. Accepted data URLs, image bytes, dimensions and MIME types are stored exactly as submitted. Unchanged submitted images are revalidated when policies change. Omitted images are preserved; validation failure leaves all existing values intact.

The authentication process does not load an image codec or decompress image pixels. GdkPixbuf is not a build or runtime dependency. Binary inspection lives in libMantids30 as `Mantids30::Core::Memory::Images` (`<Mantids30/Core/Memory/images.h>`). Build and install the updated `Mantids30_Core_Memory` component before building this daemon. Its readers use the bounded binary containers in `Core::Memory::Containers`: checked typed reads, bounded skips and sections replace manual offsets and pointer arithmetic. Account field definitions, JSON attributes and data URL decoding stay in `AccountImage`. The bounded metadata readers follow the [PNG container specification](https://www.w3.org/TR/png-3/), [JPEG marker format](https://www.w3.org/Graphics/JPEG/itu-t81.pdf) and [GIF block format](https://www.w3.org/Graphics/GIF/spec-gif89a.txt). They skip compressed image payloads and do not interpret embedded metadata.

These checks enforce upload policy and basic container structure; they do not prove that compressed pixels are decodable or that a file is harmless to every image decoder. Browsers decode images for preview and display and may reject an accepted file. The original bytes remain untrusted after storage. If complete decoding or image transformation is added later, it should run in a separate restricted process rather than in the authentication daemon.

The authenticated portals and session auth handler expose `GET /api/v1/getProfileImage`, returning the original JPEG, PNG or GIF data URL as `{"image": "data:image/jpeg;base64,..."}` or `{"image": null}`. Registration and handling live in the shared `AccountImages_Endpoints` module, called through `addEndpoints_ProfileImages` by each portal dispatcher and the session auth handler. The subject always comes from the verified session, and responses use `Cache-Control: no-store`. Field visibility is respected. No account UUID parameter, public lookup or login endpoint is provided.

The shared `accountImages` browser helper mounts circular avatars and reusable upload controls. It runs only after authenticated portal session initialization. The user profile displays a large circular avatar; both account menus display the same photo, with initials as fallback. Preview data stays local until the user saves, and discard reloads the stored value.

Image fields are excluded from token claims, account display names, directory search and column views regardless of their visibility flags. Login pages, login cookies, refresh tokens and authentication decisions do not use the photo. A 2 MiB image would exceed typical cookie limits if embedded in a JWT, so portals fetch it separately after login. API synchronization remains separately opt-in through its existing visibility setting.

Applications using the `/auth` proxy can opt in through the shared `auth.js` helper
after validating their session:

```html
<span id="account-avatar" aria-hidden="true">User</span>
<script>
  void ufad3LoadProfileImage(document.getElementById('account-avatar'));
</script>
```

`ufad3LoadProfileImage(container)` fetches `/auth/api/v1/getProfileImage` with
same-origin credentials and no caching. It accepts only bounded JPEG, PNG and GIF
data URLs and replaces the container's children only after the browser loads the
image. Missing photos, failed requests and decoding errors retain the existing
fallback. Calling it with a missing container is a no-op. Loading `auth.js` alone
does not request a photo. Applications own container sizing, image styling and
when to call the helper; no application-specific ID or CSS is required by it.
