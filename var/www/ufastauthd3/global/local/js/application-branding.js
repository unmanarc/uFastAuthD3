/** @brief Render application images using raster data URLs and DOM nodes only. */
const applicationBrandingUI = (() => {
    /** @brief Reject remote URLs, SVG and executable schemes at every rendering boundary. */
    function isImageURL(value) {
        return typeof value === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value);
    }

    /** @brief Build a decorative icon with an accessible text label supplied by its caller. */
    function createIcon(value) {
        const container = document.createElement('span');
        container.className = 'application-icon';
        container.setAttribute('aria-hidden', 'true');
        const fallback = document.createElement('i');
        fallback.className = 'fas fa-window-maximize';
        container.append(fallback);
        if (isImageURL(value)) {
            const image = document.createElement('img');
            image.alt = '';
            image.src = value;
            image.dataset.applicationIcon = 'true';
            fallback.hidden = true;
            container.prepend(image);
        }
        return container;
    }

    // Capture also handles images serialized by DataTables, where per-node listeners are lost.
    document.addEventListener('error', event => {
        const image = event.target;
        if (image instanceof HTMLImageElement && image.dataset.applicationIcon === 'true') {
            image.hidden = true;
            image.parentElement.querySelector('i').hidden = false;
        }
    }, true);

    /** @brief Display a nullable application logo, hiding failed or absent images. */
    function setLogo(image, value) {
        image.hidden = true;
        image.removeAttribute('src');
        image.onload = () => { image.hidden = false; };
        image.onerror = () => { image.hidden = true; };
        if (isImageURL(value)) {
            image.src = value;
        }
    }

    return { isImageURL, createIcon, setLogo };
})();
