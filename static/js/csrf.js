/**
 * Tu dong gan header X-CSRF-Token cho moi request fetch thay doi du lieu
 * (POST/PUT/PATCH/DELETE) gui ve cung origin.
 * Token duoc server render vao thuoc tinh data-csrf-token cua the script.
 * Script nay phai nap TRUOC cac script trang (khong dung defer).
 */
"use strict";

(() => {

    const script = document.currentScript;

    const token = script ? script.dataset.csrfToken : "";

    if (!token || window.__csrfFetchInstalled) {
        return;
    }

    window.__csrfFetchInstalled = true;

    window.CSRF_TOKEN = token;

    const originalFetch = window.fetch.bind(window);

    const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

    window.fetch = (input, init = {}) => {

        const method = String(
            init.method
            || (input instanceof Request ? input.method : "GET")
        ).toUpperCase();

        const url = new URL(
            input instanceof Request ? input.url : String(input),
            window.location.href
        );

        if (SAFE.has(method) || url.origin !== window.location.origin) {
            return originalFetch(input, init);
        }

        const headers = new Headers(
            init.headers
            || (input instanceof Request ? input.headers : undefined)
        );

        headers.set("X-CSRF-Token", token);

        return originalFetch(input, {
            ...init,
            headers,
            credentials: init.credentials || "same-origin"
        });
    };

})();
