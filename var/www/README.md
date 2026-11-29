# Managing Web Resource Dependencies

## Portal interface

The admin and account portals share `ufastauthd3/global/local/css/interface.css`
and `ufastauthd3/global/local/js/portal-ui.js`. These extend the existing Bootstrap,
DataTables, jQuery, and Font Awesome components. The main header and footer includes
own the page shell; individual pages supply their title, description, and content.
The sign-in portal uses the same design tokens and its own responsive `login.css`.

Admin navigation is defined in `portals/admin/includes/inc.navigation.html` and
grouped into Administration (accounts and applications) and Settings (configuration).
Add new links to their owning section; `data-navigation-section` also supplies the
section name above the active page heading.

Table controls, accessible icon labels, scroll regions, and modal sizing are shared
enhancements. Keep page-specific API requests and DataTables column definitions in
their existing pages. No additional browser dependencies are required.

Boolean fields use Bootstrap `form-switch` styling. The shared initializer applies
it to existing and dynamically inserted checkbox inputs, preserving their IDs,
native checked/disabled states, labels, and event handlers. Tab lists wrap across
multiple rows; avoid introducing fixed widths or horizontal scrolling for tabs.

Account detail values are strings in the API. Use `portalUI.parseBooleanField`
when loading a boolean detail and `portalUI.readAccountFieldValue` when saving it;
JavaScript treats the stored string `"false"` as truthy. Token cookie settings live
inside `tokensConfiguration`; nullable configuration groups must reset the form
instead of leaving values from a previously edited application or credential slot.

### Browser verification

After building assets, run these commands from the repository root. The interface
check requires Python Playwright and an installed Chrome or Chromium executable;
it intercepts all requests and uses fixture data without a running daemon.

```bash
python3 tests/browser_interface.py --screenshots /tmp/ufastauthd3-previews
python3 tests/browser_regressions.py
python3 tests/browser_branding.py
```

The interface check covers all portal pages at desktop, 390px, and 320px widths,
mobile navigation, table search and retries, application filtering, edit dialogs,
notifications, password visibility, and sign-in error recovery.
It also checks saved field flags, nullable token configuration, cookie settings,
switching between password policies, and boolean account/profile save payloads.

## Update Packages
This command updates the specified npm packages to their latest versions available in the registry, modifying the `package-lock.json` and updating the `node_modules` directory accordingly.

```bash
npm install -D browserify terser
npm update jquery bootstrap datatables.net datatables.net-bs5 @fortawesome/fontawesome-free jssha qrcode otplib
```

## Install files into the project

This command executes the build process defined in the project's `package.json` file, which compiles, processes, and copies the downloaded resources into the `ufastauthd3/global/assets/` directory structure for direct use in the application.

```bash
npm run build-assets
```

### 📦 Managed Dependencies
| Package | Purpose |
| :--- | :--- |
| `jquery` & `bootstrap` | Core UI framework & JavaScript utilities |
| `datatables.net` & `datatables.net-dt` | Advanced table sorting, searching, and pagination |
| `@fortawesome/fontawesome-free` | Icon library |
| `jssha` | Client-side SHA cryptographic hashing |
| `qrcodejs` (`^1.5.6`) | QR code generation for 2FA setup *(replaces `qrcode-generator`)* |
| `otplib` (`^13.4.0`) | TOTP generation & verification for Two-Factor Authentication |
