import "./browser-origin.js";

const normalizeOrigin = globalThis.vaulteeBrowserOrigin;
let active;

// Fill lifecycle states (see background.js):
// idle -> selecting -> waiting-desktop -> awaiting-return -> filling ->
// completed | canceled. Tab switch, navigation (including same-origin reload,
// SPA/BFCache cases), frame/document replacement, tab close, permission loss,
// lock/revoke/disconnect, timeout, or worker restart cancels from any state.
// Browser window defocus/occlusion during intentional desktop approval does
// NOT cancel; final DOM writes still require the exact active, focused,
// visible top-level document. Time bounds: selection 60s, desktop approval
// 120s, return 30s, overall operation 180s.

export function isLoginFixture(url) {
    if (!normalizeOrigin(url)) return false;
    const parsed = new URL(url);
    return parsed.hostname === "127.0.0.1" && parsed.pathname === "/vaultee-login-fixture" && !parsed.search && !parsed.hash;
}

export function isRegisterFixture(url) {
    if (!normalizeOrigin(url)) return false;
    const parsed = new URL(url);
    return parsed.hostname === "127.0.0.1" && parsed.pathname === "/vaultee-register-fixture" && !parsed.search && !parsed.hash;
}

chrome.tabs.onActivated.addListener(({ tabId, windowId }) => {
    if (active?.windowId === windowId && active.tabId !== tabId) active.lifetime.abort();
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
    if (active?.tabId === tabId && (change.url !== undefined || change.status === "loading")) active.lifetime.abort();
});
chrome.tabs.onRemoved.addListener(tabId => {
    if (active?.tabId === tabId) active.lifetime.abort();
});

// Development only. Synthetic generation fill on the register fixture.
export async function runSyntheticNewPasswordFill(tab) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active || !isRegisterFixture(tab.url)) return;
    const filled = await fillNewPasswordAfterAuthorization(tab, async () => "synthetic-generated-00");
    await chrome.action.setBadgeText({ tabId: tab.id, text: filled ? "OK" : "X" }).catch(() => {});
}

// Development only. The isolated fixture receives fixed synthetic values.
export async function runSyntheticFill(tab) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active || !isLoginFixture(tab.url)) return;
    const filled = await fillAfterAuthorization(tab, async () => ({
        username: "vaultee-fixture-user", password: "synthetic-login-only"
    }));
    await chrome.action.setBadgeText({ tabId: tab.id, text: filled ? "OK" : "X" }).catch(() => {});
}

// Single-phase immediate fill for the synthetic fixture only. Requires the
// browser window to stay focused throughout; real desktop approval uses the
// two-phase arm/complete path below so the user can move to Desktop and back.
export async function fillAfterAuthorization(tab, authorize) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active) return false;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return false;
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(60000)]);
    const request = crypto.randomUUID();
    active = { tabId, windowId, lifetime, state: "filling" };
    let filled = false;
    let documentId;
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) return false;
        documentId = script.documentId;
        await requireCurrentTab(tabId, windowId, url, signal, true);

        const [armed] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: armTarget, args: [request, origin, url]
        });
        if (armed?.frameId !== 0 || armed.documentId !== documentId || armed.result !== true) return false;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const credential = await authorize(Object.freeze({ tabId, frameId: 0, documentId, origin }), signal);
        if (!credential) return false;
        await requireCurrentTab(tabId, windowId, url, signal, true);

        const [write] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: useTarget, args: [request, { username: credential.username, password: credential.password }]
        });
        filled = write?.frameId === 0 && write.documentId === documentId && write.result === true;
        return filled;
    } catch {
        // Closed, hidden, or navigated tabs fail closed.
        return false;
    } finally {
        if (documentId && !filled) {
            await chrome.scripting.executeScript({
                target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
                func: useTarget, args: [request, null]
            }).catch(() => {});
        }
        if (active?.lifetime === lifetime) active = undefined;
    }
}

// Two-phase desktop approval path. Phase 1 arms the exact login target while
// the website is foreground, then returns a pending handle so the caller can
// run desktop approval while Desktop is foreground. Phase 2 (complete or
// validate on explicit second toolbar action) re-validates the exact active,
// focused top-level document before any DOM write. The pending handle retains
// tab/document/origin binding only; ciphertext/plaintext ownership stays with
// the privileged background caller and is never written to browser storage.
export async function armDesktopFill(tab, operationSignal) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active) return null;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return null;
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, operationSignal, AbortSignal.timeout(180000)]);
    const request = crypto.randomUUID();
    active = { tabId, windowId, lifetime, state: "selecting", url, origin };
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) throw new Error("Tab changed");
        const documentId = script.documentId;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [armed] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: armTarget, args: [request, origin, url]
        });
        if (armed?.frameId !== 0 || armed.documentId !== documentId || armed.result !== true)
            throw new Error("Tab changed");
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const pending = Object.freeze({ tabId, windowId, url, origin, documentId, request, lifetime, signal });
        active.state = "waiting-desktop";
        active.pending = pending;
        return pending;
    } catch {
        if (active?.lifetime === lifetime) active = undefined;
        return null;
    }
}

// Phase 2 credential write. Requires an explicit user gesture on the original
// website (second toolbar click). Re-validates focused top-level context and
// consumes the armed target exactly once. Returns true only on verified write.
export async function completeDesktopFill(pending, credential) {
    if (!pending || active?.pending !== pending || !credential) return false;
    const { tabId, windowId, url, documentId, request, signal } = pending;
    active.state = "filling";
    try {
        signal.throwIfAborted();
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [write] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: useTarget, args: [request, { username: credential.username, password: credential.password }]
        });
        return write?.frameId === 0 && write.documentId === documentId && write.result === true;
    } catch {
        return false;
    } finally {
        await cancelDesktopFill(pending);
    }
}

// Phase 2 return validation for metadata/review-gate flows that carry no DOM
// credential. Proves the user returned to the same active, focused document
// without writing any credential. Consumes the armed target.
export async function validateDesktopReturn(pending) {
    if (!pending || active?.pending !== pending) return false;
    const { tabId, windowId, url, documentId, request, signal } = pending;
    active.state = "filling";
    try {
        signal.throwIfAborted();
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [probe] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: probeTarget, args: [request, url]
        });
        return probe?.frameId === 0 && probe.documentId === documentId && probe.result === true;
    } catch {
        return false;
    } finally {
        await cancelDesktopFill(pending);
    }
}

export async function cancelDesktopFill(pending) {
    if (pending && active?.pending !== pending) return;
    const target = pending ?? active?.pending;
    const owner = active;
    active = undefined;
    if (!target) return;
    try {
        await chrome.scripting.executeScript({
            target: { tabId: target.tabId, documentIds: [target.documentId] }, world: "ISOLATED",
            func: useTarget, args: [target.request, null]
        }).catch(() => {});
    } finally {
        try { owner?.lifetime.abort(); } catch { }
    }
}

// Single-phase immediate fill for the synthetic generation fixture only.
export async function fillNewPasswordAfterAuthorization(tab, authorize) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active) return false;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return false;
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(60000)]);
    const request = crypto.randomUUID();
    active = { tabId, windowId, lifetime, state: "filling" };
    let filled = false;
    let documentId;
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) return false;
        documentId = script.documentId;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [armed] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: armNewTarget, args: [request, origin, url]
        });
        if (armed?.frameId !== 0 || armed.documentId !== documentId || armed.result !== true) return false;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const password = await authorize(Object.freeze({ tabId, frameId: 0, documentId, origin }), signal);
        if (typeof password !== "string" || !password) return false;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [write] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: useNewTarget, args: [request, password]
        });
        filled = write?.frameId === 0 && write.documentId === documentId && write.result === true;
        return filled;
    } catch {
        return false;
    } finally {
        if (documentId && !filled) {
            await chrome.scripting.executeScript({
                target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
                func: useNewTarget, args: [request, null]
            }).catch(() => {});
        }
        if (active?.lifetime === lifetime) active = undefined;
    }
}

// Two-phase generation path: arm the new-password target while the website
// is foreground; the caller runs desktop approval, then completes on an
// explicit return. Mirrors armDesktopFill.
export async function armDesktopNewPassword(tab, operationSignal) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active) return null;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return null;
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, operationSignal, AbortSignal.timeout(180000)]);
    const request = crypto.randomUUID();
    active = { tabId, windowId, lifetime, state: "selecting", url, origin };
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) throw new Error("Tab changed");
        const documentId = script.documentId;
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [armed] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: armNewTarget, args: [request, origin, url]
        });
        if (armed?.frameId !== 0 || armed.documentId !== documentId || armed.result !== true)
            throw new Error("Tab changed");
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const pending = Object.freeze({ tabId, windowId, url, origin, documentId, request, lifetime, signal, kind: "new-password" });
        active.state = "waiting-desktop";
        active.pending = pending;
        return pending;
    } catch {
        if (active?.lifetime === lifetime) active = undefined;
        return null;
    }
}

export async function completeDesktopNewPassword(pending, password) {
    if (!pending || active?.pending !== pending || pending.kind !== "new-password" || typeof password !== "string") return false;
    const { tabId, windowId, url, documentId, request, signal } = pending;
    active.state = "filling";
    try {
        signal.throwIfAborted();
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [write] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: useNewTarget, args: [request, password]
        });
        return write?.frameId === 0 && write.documentId === documentId && write.result === true;
    } catch {
        return false;
    } finally {
        await cancelDesktopFill(pending);
    }
}

// One-shot save/update capture. The caller must invoke these synchronously
// from a genuine user gesture. Each reads once and never observes the page.
export async function captureSaveCandidate(tab) {
    if (!Number.isInteger(tab.id) || tab.incognito || !tab.active) return null;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return null;
    const signal = AbortSignal.timeout(10000);
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) return null;
        const documentId = script.documentId;
        const [read] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [documentId] }, world: "ISOLATED",
            func: readCandidate, args: [origin]
        });
        if (read?.frameId !== 0 || read.documentId !== documentId) return null;
        const candidate = read.result;
        if (!candidate || typeof candidate.username !== "string" || typeof candidate.password !== "string" ||
            !candidate.password || candidate.password.length > 16384) return null;
        return Object.freeze({ tabId, origin, documentId, username: candidate.username.slice(0, 1024), password: candidate.password });
    } catch {
        return null;
    }
}

export async function captureChangeCandidate(tab) {
    if (!Number.isInteger(tab.id) || tab.incognito || !tab.active) return null;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return null;
    const signal = AbortSignal.timeout(10000);
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js", "login-target.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) return null;
        const [read] = await chrome.scripting.executeScript({
            target: { tabId, documentIds: [script.documentId] }, world: "ISOLATED",
            func: readChange, args: [origin]
        });
        if (read?.frameId !== 0 || read.documentId !== script.documentId) return null;
        const candidate = read.result;
        if (!candidate || typeof candidate.password !== "string" ||
            !candidate.password || candidate.password.length > 16384) return null;
        return Object.freeze({ origin, password: candidate.password });
    } catch {
        return null;
    }
}

// Context-only binding for flows that write nothing to the DOM (save
// consent, update selection). Validates the exact tab/document/origin and
// registers for tab-change cancellation without arming a fill target.
export async function bindDesktopContext(tab, operationSignal) {
    if (active || !Number.isInteger(tab.id) || tab.incognito || !tab.active) return null;
    const { id: tabId, windowId, url } = tab;
    const origin = normalizeOrigin(url);
    if (!origin) return null;
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, operationSignal, AbortSignal.timeout(180000)]);
    active = { tabId, windowId, lifetime, state: "selecting", url, origin };
    try {
        await requireCurrentTab(tabId, windowId, url, signal, true);
        const [script] = await chrome.scripting.executeScript({
            target: { tabId, frameIds: [0] }, world: "ISOLATED",
            files: ["browser-origin.js"]
        });
        if (script?.frameId !== 0 || !script.documentId) throw new Error("Tab changed");
        const pending = Object.freeze({ tabId, windowId, url, origin, documentId: script.documentId, request: crypto.randomUUID(), lifetime, signal, kind: "context" });
        active.state = "waiting-desktop";
        active.pending = pending;
        return pending;
    } catch {
        if (active?.lifetime === lifetime) active = undefined;
        return null;
    }
}

// Relaxed mode (requireFocused=false) permits the browser window to be
// unfocused while the user approves in Desktop, but still requires the same
// active tab, URL, and completed load. Strict mode additionally requires the
// window to be focused; all DOM writes use strict mode.
async function requireCurrentTab(tabId, windowId, url, signal, requireFocused) {
    const live = await chrome.tabs.get(tabId);
    signal.throwIfAborted();
    if (!live.active || live.incognito || live.windowId !== windowId ||
        live.url !== url || live.status !== "complete" || live.pendingUrl) throw new Error("Tab changed");
    if (requireFocused) {
        const window = await chrome.windows.get(windowId);
        signal.throwIfAborted();
        if (!window.focused) throw new Error("Tab changed");
    }
}

// Relaxed tab binding check for use during desktop approval. Exported for the
// background orchestrator so it can distinguish intentional defocus (allowed)
// from a changed tab/document (cancel) without trusting page content.
export async function isSameTabDuringApproval(pending) {
    if (!pending) return false;
    try {
        pending.signal.throwIfAborted();
        await requireCurrentTab(pending.tabId, pending.windowId, pending.url, pending.signal, false);
        return true;
    } catch {
        return false;
    }
}

// Chrome serializes these functions. Their dependencies are in the isolated world.
function armTarget(request, origin, url) {
    globalThis.vaulteePendingFill?.target.cancel();
    delete globalThis.vaulteePendingFill;
    if (document.URL !== url || globalThis.vaulteeBrowserOrigin(document.URL) !== origin) return false;
    const target = globalThis.vaulteeLoginTarget.rememberLoginTarget(document, origin, globalThis.vaulteeBrowserOrigin);
    if (!target) return false;
    globalThis.vaulteePendingFill = { request, target };
    return true;
}

function probeTarget(request, url) {
    const armed = globalThis.vaulteePendingFill;
    if (armed?.request !== request || document.URL !== url) return false;
    // Mirror the fill path's own foreground requirements: a minimized or
    // otherwise unfocused document must not validate a return.
    return document.visibilityState === "visible" && document.hasFocus();
}

function useTarget(request, credential) {
    const armed = globalThis.vaulteePendingFill;
    if (armed?.request !== request) return false;
    delete globalThis.vaulteePendingFill;
    if (!credential) {
        armed.target.cancel();
        return false;
    }
    return armed.target.fill(credential);
}

function armNewTarget(request, origin, url) {
    globalThis.vaulteePendingFill?.target.cancel();
    delete globalThis.vaulteePendingFill;
    if (document.URL !== url || globalThis.vaulteeBrowserOrigin(document.URL) !== origin) return false;
    const target = globalThis.vaulteeLoginTarget.rememberNewPasswordTarget(document, origin, globalThis.vaulteeBrowserOrigin);
    if (!target) return false;
    globalThis.vaulteePendingFill = { request, target };
    return true;
}

function useNewTarget(request, password) {
    const armed = globalThis.vaulteePendingFill;
    if (armed?.request !== request) return false;
    delete globalThis.vaulteePendingFill;
    if (typeof password !== "string" || !password) {
        armed.target.cancel();
        return false;
    }
    return armed.target.fillNew(password);
}

function readCandidate(origin) {
    if (globalThis.vaulteeBrowserOrigin(document.URL) !== origin) return null;
    return globalThis.vaulteeLoginTarget.readSaveCandidate(document, origin, globalThis.vaulteeBrowserOrigin);
}

function readChange(origin) {
    if (globalThis.vaulteeBrowserOrigin(document.URL) !== origin) return null;
    const found = globalThis.vaulteeLoginTarget.findNewPasswordFields(document, origin, globalThis.vaulteeBrowserOrigin);
    if (!found || found.kind !== "change" || !found.fresh[0]?.value) return null;
    return { password: found.fresh[0].value };
}
