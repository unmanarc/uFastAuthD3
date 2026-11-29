/** @file Authenticated account photo display and reusable image field controls. */
const accountImages = (() => {
    'use strict';
    const maxBytes = 2 * 1024 * 1024;
    let refreshVersion = 0;

    /** @brief Accept bounded inline raster images only; never fetch a user-supplied URL. */
    function isImage(value) {
        return typeof value === 'string' && value.length <= 32 + 4 * Math.ceil(maxBytes / 3) &&
            /^data:image\/(png|jpeg|gif);base64,[A-Za-z0-9+/]+={0,2}$/.test(value);
    }

    /** @brief Set a circular photo, retaining the caller's fallback when loading fails. */
    function display(container, value) {
        container.querySelectorAll('img').forEach(image => { image.remove(); });
        container.classList.remove('has-account-image');
        if (!isImage(value)) {
            return;
        }
        const image = document.createElement('img');
        image.alt = '';
        image.onload = () => { container.classList.add('has-account-image'); };
        image.onerror = () => { image.remove(); container.classList.remove('has-account-image'); };
        image.src = value;
        container.append(image);
    }

    /** @brief Refresh only the current authenticated account's avatar after session readiness. */
    async function refresh() {
        const version = ++refreshVersion;
        if (!await ufad3SessionReady) {
            return;
        }
        try {
            const response = await fetch('/api/v1/getProfileImage', {credentials: 'same-origin', cache: 'no-store'});
            if (!response.ok) {
                return;
            }
            const result = await response.json();
            if (version === refreshVersion) {
                document.querySelectorAll('[data-account-image]').forEach(container => { display(container, result.image); });
            }
        } catch (error) {
            // An unavailable photo must not interfere with the authenticated portal.
        }
    }

    /** @brief Create one serializable value plus file selection, preview and removal controls. */
    function mount(input, field, changed) {
        const policy = field.extendedAttribs?.image ?? {};
        const types = policy.mimeTypes ?? ['image/jpeg', 'image/png', 'image/gif'];
        const byteLimit = policy.maxBytes ?? maxBytes;
        const widthLimit = policy.maxWidth ?? 4096;
        const heightLimit = policy.maxHeight ?? 4096;
        const editable = !input.disabled;
        input.value = field.value ?? '';
        input.dataset.imageField = 'true';
        const control = document.createElement('div');
        control.className = 'account-image-control';
        const preview = document.createElement('span');
        preview.className = 'account-image-preview';
        const fallback = document.createElement('i');
        fallback.className = 'fa-solid fa-user';
        fallback.setAttribute('aria-hidden', 'true');
        preview.append(fallback);
        preview.setAttribute('role', 'img');
        preview.setAttribute('aria-label', field.description || 'Account image');
        const picker = document.createElement('input');
        picker.type = 'file';
        picker.className = 'form-control';
        picker.accept = types.join(',');
        picker.disabled = !editable;
        picker.setAttribute('aria-label', 'Upload ' + (field.description || 'image'));
        const hint = document.createElement('p');
        hint.className = 'text-muted small mb-0';
        hint.textContent = `${types.map(type => type.slice(6).toUpperCase()).join(', ')} · Up to ${Math.round(byteLimit / 1024)} KB · Maximum ${widthLimit}×${heightLimit} pixels. Recommended: 400×400. Static images only.`;
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'btn btn-outline-secondary btn-sm';
        remove.textContent = 'Remove photo';
        remove.disabled = !editable;
        const actions = document.createElement('div');
        actions.className = 'account-image-actions';
        actions.append(picker, hint, remove);
        control.append(preview, actions);
        input.after(control);
        display(preview, input.value);
        let revision = 0;

        /** @brief Publish only completely decoded local files; keep the previous value on failure. */
        picker.addEventListener('change', async () => {
            const file = picker.files[0];
            if (!file) {
                return;
            }
            const current = ++revision;
            input.dataset.imageLoading = 'true';
            try {
                if (!types.includes(file.type) || file.size > byteLimit || file.size === 0) {
                    throw new Error('Choose an allowed image within the file size limit.');
                }
                const value = await new Promise((resolve, reject) => {
                    const reader = new FileReader();
                    reader.onload = () => { resolve(reader.result); };
                    reader.onerror = () => { reject(new Error('Unable to read this image.')); };
                    reader.readAsDataURL(file);
                });
                const image = new Image();
                image.src = value;
                await image.decode();
                if (image.naturalWidth > widthLimit || image.naturalHeight > heightLimit) {
                    throw new Error('This image exceeds the allowed dimensions.');
                }
                if (current === revision && input.isConnected) {
                    input.value = value;
                    display(preview, value);
                    changed();
                }
            } catch (error) {
                if (current === revision && input.isConnected) {
                    showTextToastError(error.message || 'Unable to load this image.');
                }
            } finally {
                if (current === revision) {
                    delete input.dataset.imageLoading;
                    picker.value = '';
                }
            }
        });
        remove.addEventListener('click', () => {
            ++revision;
            delete input.dataset.imageLoading;
            input.value = '';
            picker.value = '';
            display(preview, null);
            changed();
        });
    }

    return Object.freeze({display, refresh, mount, isImage});
})();
