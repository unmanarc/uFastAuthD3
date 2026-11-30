/** @file Solve the registration proof of work away from the interface thread. */
importScripts('sha.js');

/** @brief Find a SHA-256 digest with the server-requested number of leading hexadecimal zeroes. */
self.onmessage = function (event) {
    const {nonce, difficulty} = event.data;
    const prefix = '0'.repeat(difficulty);
    for (let counter = 0; counter < Number.MAX_SAFE_INTEGER; ++counter) {
        const hash = new jsSHA('SHA-256', 'TEXT');
        hash.update(nonce + ':' + counter);
        if (hash.getHash('HEX').startsWith(prefix)) {
            self.postMessage({solution: String(counter)});
            return;
        }
    }
};
