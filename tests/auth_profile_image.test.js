'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const helperPath = path.resolve(__dirname, '../var/www/ufastauthd3/authhandler/assets/js/auth.js');
const fallback = {};
const container = {children: [fallback], replaceChildren(image) { this.children = [image]; }};
const images = [];
let reads = 0;
let response;
const context = vm.createContext({
    ufad3_maxAge: 3600,
    // Renewal pages skip automatic session monitoring, so only explicit helper calls run.
    window: {location: {pathname: '/auth/retokenize/'}},
    document: {createElement: tag => {
        assert.equal(tag, 'img');
        const image = {};
        images.push(image);
        return image;
    }},
    container,
    fetch: async (url, options) => {
        reads++;
        assert.equal(url, '/auth/api/v1/getProfileImage');
        assert.equal(options.credentials, 'same-origin');
        assert.equal(options.cache, 'no-store');
        return response();
    }
});
vm.runInContext(fs.readFileSync(helperPath, 'utf8'), context);

/** @brief Exercise the public auth helper with application-owned fallback content. */
async function main() {
    assert.equal(reads, 0, 'Loading auth.js must not automatically request a photo');
    await vm.runInContext('ufad3LoadProfileImage(null)', context);
    assert.equal(reads, 0);
    for (const mime of ['png', 'jpeg', 'gif']) {
        const value = `data:image/${mime};base64,AAAA`;
        response = async () => ({ok: true, json: async () => ({image: value})});
        await vm.runInContext('ufad3LoadProfileImage(container)', context);
        const image = images.at(-1);
        assert.equal(image.src, value);
        assert.equal(image.alt, '');
        assert.equal(container.children[0], fallback, 'Retain fallback until decoding succeeds');
        image.onload();
        assert.equal(container.children[0], image);
        container.children = [fallback];
    }
    for (const image of [null, '', 'https://example.test/photo.png', 'data:image/svg+xml;base64,PHN2Zz4=',
        'data:image/png;base64,' + 'A'.repeat(2800000)]) {
        response = async () => ({ok: true, json: async () => ({image})});
        await vm.runInContext('ufad3LoadProfileImage(container)', context);
        assert.equal(images.length, 3);
        assert.equal(container.children[0], fallback);
    }
    for (const failure of [
        async () => ({ok: false}),
        async () => { throw new Error('Offline'); },
        async () => ({ok: true, json: async () => { throw new SyntaxError('Invalid JSON'); }})
    ]) {
        response = failure;
        await vm.runInContext('ufad3LoadProfileImage(container)', context);
        assert.equal(container.children[0], fallback);
    }
    console.log('PASS: opt-in shared profile-image helper, inline raster policy and fallback on failures');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
