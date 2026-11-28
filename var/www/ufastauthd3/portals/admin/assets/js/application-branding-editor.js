/** @brief Edit nullable application images independently from security settings. */
const applicationBrandingEditor = (() => {
    const root = document.getElementById('applicationBrandingEditor');
    const fields = ['icon', 'logo'];
    let appName = '';
    let saved = {};
    let patch = {};
    let version = 0;
    let saving = false;
    const reads = new Map();

    /** @brief Show saved or proposed images and synchronize pending controls. */
    function render() {
        fields.forEach(kind => {
            const value = Object.hasOwn(patch, kind) ? patch[kind] : saved[kind];
            applicationBrandingUI.setLogo(root.querySelector(`[data-preview="${kind}"]`), value);
            root.querySelector(`[data-empty="${kind}"]`).hidden = !!value;
            root.querySelector(`[data-remove="${kind}"]`).disabled = saving || !value;
        });
        root.querySelector('fieldset').disabled = saving || !appName;
        root.querySelector('[data-save]').disabled = saving || reads.size > 0 || Object.keys(patch).length === 0;
        root.querySelector('[data-discard]').disabled = saving || (reads.size === 0 && Object.keys(patch).length === 0);
        root.setAttribute('aria-busy', String(saving || reads.size > 0));
    }

    /** @brief Invalidate old file reads when opening or discarding an application. */
    function load(name, branding) {
        version++;
        appName = name;
        saved = { ...branding };
        patch = {};
        reads.clear();
        saving = false;
        root.querySelectorAll('input').forEach(input => { input.value = ''; });
        root.querySelector('[data-feedback]').textContent = '';
        render();
        document.getElementById('editApplicationIcon').replaceChildren(applicationBrandingUI.createIcon(saved.icon));
    }

    /** @brief Keep unrelated details refreshes from discarding image edits or newer saved images. */
    function refresh(name, branding, readVersion) {
        if (readVersion !== version || saving || reads.size || Object.keys(patch).length) {
            return;
        }
        load(name, branding);
    }

    /** @brief Identify the editor state associated with an application information request. */
    function getVersion() {
        return version;
    }

    /** @brief Read and decode a bounded raster file before proposing an image change. */
    async function selectFile(kind, input) {
        const file = input.files[0];
        if (!file) {
            return;
        }
        const operation = { version };
        reads.set(kind, operation);
        render();
        try {
            const limit = (kind === 'icon' ? 64 : 256) * 1024;
            if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type) || file.size > limit) {
                throw new Error(`Choose a PNG, JPEG or WebP image up to ${limit / 1024} KiB.`);
            }
            const value = await new Promise((resolve, reject) => {
                const reader = new FileReader();
                reader.onload = () => resolve(reader.result);
                reader.onerror = () => reject(new Error('Could not read this image.'));
                reader.readAsDataURL(file);
            });
            const image = new Image();
            image.src = value;
            await image.decode();
            if (reads.get(kind) !== operation || operation.version !== version) {
                return;
            }
            patch[kind] = value;
            root.querySelector('[data-feedback]').textContent = 'Image ready. Save images to apply your changes.';
        } catch (error) {
            if (reads.get(kind) === operation && operation.version === version) {
                root.querySelector('[data-feedback]').textContent = error.message || 'Choose a valid image.';
            }
        } finally {
            if (reads.get(kind) === operation && operation.version === version) {
                reads.delete(kind);
                input.value = '';
                render();
            }
        }
    }

    fields.forEach(kind => {
        const input = root.querySelector(`[data-file="${kind}"]`);
        input.addEventListener('change', () => { selectFile(kind, input); });
        root.querySelector(`[data-remove="${kind}"]`).addEventListener('click', () => {
            reads.delete(kind);
            patch[kind] = null;
            input.value = '';
            root.querySelector('[data-feedback]').textContent = 'Image will be removed when you save.';
            render();
        });
    });

    root.querySelector('[data-discard]').addEventListener('click', () => { load(appName, saved); });
    root.querySelector('[data-save]').addEventListener('click', () => {
        if (saving || reads.size || !appName || !Object.keys(patch).length) {
            return;
        }
        const operation = { version, appName };
        saving = true;
        render();
        $.ajax({
            url: '/api/v1/updateApplicationBranding',
            type: 'PATCH',
            contentType: 'application/json',
            data: JSON.stringify({ appName, branding: patch }),
            success: function (response) {
                if (operation.version !== version || operation.appName !== currentApplication) {
                    return;
                }
                load(appName, response);
                root.querySelector('[data-feedback]').textContent = 'Application images saved.';
                showTextToastSuccess('Application images updated successfully.');
                if ($.fn.dataTable.isDataTable('#applicationsTable')) {
                    $('#applicationsTable').DataTable().ajax.reload(null, false);
                }
            },
            error: function (xhr, status, error) {
                if (operation.version !== version || operation.appName !== currentApplication) {
                    return;
                }
                saving = false;
                render();
                commonFunctionError(xhr, status, error);
            }
        });
    });
    render();
    return { load, refresh, getVersion };
})();
