(() => {
    const maxForms = 32;
    const maxControls = 128;

    // Pass the same normalizer used by the privileged extension. The caller must
    // separately bind its request to the browser's actual tab and document IDs.
    function rememberLoginTarget(doc, origin, normalizeOrigin) {
        const page = doc.URL;
        const win = doc.defaultView;
        const currentDocument = () => win && win.self === win.top && doc.defaultView === win &&
            doc.URL === page && doc.visibilityState === "visible" && !doc.prerendering &&
            doc.hasFocus() && normalizeOrigin(page) === origin;
        if (!origin || !currentDocument()) return null;

        const target = findLoginFields(doc, origin, normalizeOrigin);
        if (!target) return null;
        let used = false;
        const events = new AbortController();
        // Operation bound: selection (60s) + desktop approval (120s) + return
        // (30s) with margin, rounded to 180s. Final fill still requires the
        // exact visible, focused top-level document; temporary occlusion while
        // the user approves in Desktop must not cancel the armed target.
        const timer = win.setTimeout(cancel, 180000);
        function cancel() {
            used = true;
            events.abort();
            win.clearTimeout(timer);
        }
        const options = { signal: events.signal };
        win.addEventListener("pagehide", cancel, options);
        win.addEventListener("popstate", cancel, options);
        win.addEventListener("hashchange", cancel, options);
        return Object.freeze({
            fill(credential) {
                if (used) return false;
                cancel();
                if (!credential) return false;
                const { username, password } = credential;
                if (!currentDocument() || typeof username !== "string" || typeof password !== "string" ||
                    username.length > 1024 || !password || password.length > 16384) return false;

                const current = findLoginFields(doc, origin, normalizeOrigin);
                if (!current || current.form !== target.form || current.username !== target.username ||
                    current.password !== target.password || current.action !== target.action) return false;
                if (/[\r\n]/.test(password) || /[\x00-\x1f\x7f]/.test(username) ||
                    (current.username?.type === "email" && username !== username.trim()) ||
                    !fitsUtf8(username, 1024) || !fitsUtf8(password, 16384)) return false;
                if (current.password.value || (current.username?.value && current.username.value !== username)) return false;

                // Native setters leave framework-controlled properties and event
                // listeners intact. Fill both fields before dispatching page events.
                const setValue = Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value").set;
                if (current.username) setValue.call(current.username, username);
                setValue.call(current.password, password);
                for (const input of [current.username, current.password]) {
                    if (!input || !currentDocument() || !input.isConnected || input.form !== current.form) continue;
                    input.dispatchEvent(new win.Event("input", { bubbles: true, composed: true }));
                    if (currentDocument() && input.isConnected && input.form === current.form)
                        input.dispatchEvent(new win.Event("change", { bubbles: true }));
                }
                return true;
            },
            cancel
        });
    }

    function findLoginFields(doc, origin, normalizeOrigin) {
        // Image submitters are historically excluded from form.elements.
        if (!origin || doc.forms.length > maxForms || doc.querySelector("[formaction],[formmethod],[formtarget]")) return null;
        let match = null;
        for (const form of doc.forms) {
            const candidate = loginFields(form, doc, origin, normalizeOrigin);
            if (!candidate) continue;
            if (match) return null;
            match = candidate;
        }
        return match;
    }

    function qualifyForm(form, doc, origin, normalizeOrigin) {
        const win = doc.defaultView;
        if (!win || !form.isConnected || form.getRootNode() !== doc) return null;

        // Read the platform collection without resolving a named input named "elements".
        const elements = Object.getOwnPropertyDescriptor(win.HTMLFormElement.prototype, "elements").get.call(form);
        if (elements.length > maxControls) return null;
        const target = form.getAttribute("target");
        const baseTarget = doc.querySelector("base[target]")?.getAttribute("target");
        if ((target || baseTarget || "_self").toLowerCase() !== "_self" ||
            form.getAttribute("method")?.toLowerCase() !== "post") return null;

        const rawAction = form.getAttribute("action");
        let action = doc.URL;
        if (rawAction) {
            // Reject characters URL construction might silently remove or reinterpret.
            if (/[\x00-\x20\x7f\\\p{White_Space}\ufeff]/u.test(rawAction)) return null;
            if (rawAction.startsWith("//") ||
                (/^[a-z][a-z0-9+.-]*:/i.test(rawAction) && normalizeOrigin(rawAction) !== origin)) return null;
            try { action = new URL(rawAction, doc.baseURI).href; }
            catch { return null; }
        }
        if (normalizeOrigin(action) !== origin) return null;
        return { form, elements, action, win };
    }

    function usernameField(elements, form, win) {
        const named = [];
        const plausible = [];
        for (const input of elements) {
            if (!(input instanceof win.HTMLInputElement) || input.form !== form) continue;
            const hint = (input.getAttribute("autocomplete") ?? "").trim().toLowerCase().split(/\s+/u).at(-1);
            const type = input.type;
            if ((type === "text" || type === "email") && isEditable(input, form, win)) {
                if (hint === "username") named.push(input);
                else if (hint === "email" || hint === "" || hint === "on" || hint === "off") plausible.push(input);
            }
        }
        const usernames = named.length ? named : plausible;
        return usernames.length > 1 ? undefined : (usernames[0] ?? null);
    }

    function loginFields(form, doc, origin, normalizeOrigin) {
        const qualified = qualifyForm(form, doc, origin, normalizeOrigin);
        if (!qualified) return null;
        const { elements, action, win } = qualified;

        let password = null;
        for (const input of elements) {
            if (!(input instanceof win.HTMLInputElement) || input.form !== form || input.type !== "password") continue;
            const hint = (input.getAttribute("autocomplete") ?? "").trim().toLowerCase().split(/\s+/u).at(-1);
            if (password || hint === "new-password" || hint === "one-time-code" || !isEditable(input, form, win))
                return null;
            password = input;
        }

        const username = usernameField(elements, form, win);
        if (!password || username === undefined) return null;
        return { form, username, password, action };
    }

    function newPasswordFields(form, doc, origin, normalizeOrigin) {
        const qualified = qualifyForm(form, doc, origin, normalizeOrigin);
        if (!qualified) return null;
        const { elements, action, win } = qualified;

        let current = null;
        const fresh = [];
        for (const input of elements) {
            if (!(input instanceof win.HTMLInputElement) || input.form !== form || input.type !== "password") continue;
            const hint = (input.getAttribute("autocomplete") ?? "").trim().toLowerCase().split(/\s+/u).at(-1);
            if (hint === "one-time-code" || !isEditable(input, form, win)) return null;
            if (hint === "new-password") {
                if (fresh.length >= 2) return null;
                fresh.push(input);
            } else if (hint === "current-password") {
                if (current) return null;
                current = input;
            } else {
                // An unhinted password alongside new-password fields is
                // ambiguous: never guess registration vs change vs login.
                return null;
            }
        }
        if (fresh.length === 0) return null;
        const username = usernameField(elements, form, win);
        if (username === undefined) return null;
        return { form, username, current, fresh, action, kind: current ? "change" : "registration" };
    }

    function findNewPasswordFields(doc, origin, normalizeOrigin) {
        if (!origin || doc.forms.length > maxForms || doc.querySelector("[formaction],[formmethod],[formtarget]")) return null;
        let match = null;
        for (const form of doc.forms) {
            const candidate = newPasswordFields(form, doc, origin, normalizeOrigin);
            if (!candidate) continue;
            if (match) return null;
            match = candidate;
        }
        return match;
    }

    // One-shot read for the explicit save action only. The privileged caller
    // must invoke this synchronously from a genuine user gesture, never on a
    // timer, mutation observer, or submit hook.
    function readSaveCandidate(doc, origin, normalizeOrigin) {
        const found = findLoginFields(doc, origin, normalizeOrigin);
        if (!found || !found.password.value) return null;
        return { username: found.username?.value ?? "", password: found.password.value };
    }

    // One-shot generation target. Single-use across both fill actions: old
    // fill and new fill are separate authorizations and each needs a fresh
    // arm. New-password fields must be empty (refuse rather than overwrite);
    // current-password is never written by fillNew and new fields never by
    // fillCurrent.
    function rememberNewPasswordTarget(doc, origin, normalizeOrigin) {
        const page = doc.URL;
        const win = doc.defaultView;
        const currentDocument = () => win && win.self === win.top && doc.defaultView === win &&
            doc.URL === page && doc.visibilityState === "visible" && !doc.prerendering &&
            doc.hasFocus() && normalizeOrigin(page) === origin;
        if (!origin || !currentDocument()) return null;

        const target = findNewPasswordFields(doc, origin, normalizeOrigin);
        if (!target) return null;
        let used = false;
        const events = new AbortController();
        const timer = win.setTimeout(cancel, 180000);
        function cancel() {
            used = true;
            events.abort();
            win.clearTimeout(timer);
        }
        const options = { signal: events.signal };
        win.addEventListener("pagehide", cancel, options);
        win.addEventListener("popstate", cancel, options);
        win.addEventListener("hashchange", cancel, options);
        function write(password, which) {
            if (used) return false;
            cancel();
            if (typeof password !== "string" || password.length < 12 || password.length > 128 ||
                !currentDocument() || !fitsUtf8(password, 128)) return false;
            const current = findNewPasswordFields(doc, origin, normalizeOrigin);
            if (!current || current.kind !== target.kind || current.form !== target.form ||
                current.action !== target.action || !sameInputs(current.fresh, target.fresh) ||
                current.current !== target.current || current.username !== target.username) return false;
            const fields = which === "new" ? current.fresh : [current.current];
            if (which === "current" && (target.kind !== "change" || !current.current)) return false;
            for (const input of fields) {
                if (!input || input.value || !input.isConnected || input.form !== current.form) return false;
            }
            const setValue = Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value").set;
            for (const input of fields) setValue.call(input, password);
            for (const input of fields) {
                if (!input || !currentDocument() || !input.isConnected || input.form !== current.form) continue;
                input.dispatchEvent(new win.Event("input", { bubbles: true, composed: true }));
                if (currentDocument() && input.isConnected && input.form === current.form)
                    input.dispatchEvent(new win.Event("change", { bubbles: true }));
            }
            password = null;
            return true;
        }
        return Object.freeze({
            fillNew(password) { return write(password, "new"); },
            fillCurrent(password) { return write(password, "current"); },
            cancel
        });
    }

    function sameInputs(left, right) {
        return left.length === right.length && left.every((input, index) => input === right[index]);
    }

    function fitsUtf8(value, limit) {
        const buffer = new Uint8Array(limit);
        try { return new TextEncoder().encodeInto(value, buffer).read === value.length; }
        finally { buffer.fill(0); }
    }

    function isEditable(input, form, win) {
        if (!form.contains(input) || input.matches(":disabled") || input.readOnly || input.closest("[inert]") ||
            typeof input.checkVisibility !== "function" ||
            !input.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
        const rect = input.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.right > 0 &&
            rect.top < win.innerHeight && rect.left < win.innerWidth;
    }

    globalThis.vaulteeLoginTarget = Object.freeze({ rememberLoginTarget, findLoginFields, findNewPasswordFields, rememberNewPasswordTarget, readSaveCandidate });
})();
