import { encode, pairWithDesktop, requestPairedStatus, requestSyntheticStatus, selectPairedLogin, generatePairedPassword, savePairedLogin, updatePairedLogin } from "./status-client.js";
import { clearDesktopPin, createPendingIdentity, readDesktopPin } from "./pairing-store.js";

import { isLoginFixture, isRegisterFixture, runSyntheticFill, runSyntheticNewPasswordFill, armDesktopFill, validateDesktopReturn, cancelDesktopFill, isSameTabDuringApproval, armDesktopNewPassword, completeDesktopNewPassword, captureSaveCandidate, captureChangeCandidate, bindDesktopContext } from "./tab-fill.js";

// Explicit fill states: idle, selecting, waiting-desktop, awaiting-return,
// filling, completed, canceled. Transitions and time bounds:
// - idle -> selecting on toolbar click (selection 60s).
// - selecting -> waiting-desktop after a valid account choice (popup may
//   close now without canceling; closing before a choice cancels).
// - waiting-desktop -> awaiting-return when Desktop responds (desktop 120s).
// - awaiting-return -> filling on explicit second toolbar click on the
//   original website (return 30s). Tab switch, navigation (including
//   same-origin reload, SPA/BFCache), frame/document replacement, tab close,
//   permission loss, lock/revoke/disconnect, timeout, or worker restart
//   cancels from any state. Browser window defocus/occlusion during desktop
//   approval does not cancel. Final DOM work requires the exact active,
//   focused top-level document. Pending state retains ciphertext/ephemeral
//   binding only in privileged memory; no credentials/keys in storage.
let labActive = false;
let chooser;
let saver;
let operation;

chrome.action.onClicked.addListener(tab => {
    if (isLoginFixture(tab.url)) void runSyntheticFill(tab);
    else if (isRegisterFixture(tab.url)) void runSyntheticNewPasswordFill(tab);
    else void onToolbarFill(tab);
});

// Explicit Phase 3 entry points. Context-menu clicks and keyboard commands
// both count as genuine user gestures and run the same checks as the
// toolbar flow; no background observation exists.
chrome.runtime.onInstalled.addListener(() => {
    chrome.contextMenus.removeAll(() => {
        chrome.contextMenus.create({ id: "vaultee-generate", title: "Vaultee: Generate password here", contexts: ["page"] });
        chrome.contextMenus.create({ id: "vaultee-save", title: "Vaultee: Save login here", contexts: ["page"] });
        chrome.contextMenus.create({ id: "vaultee-update", title: "Vaultee: Update saved password here", contexts: ["page"] });
    });
});
chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (!tab || tab.incognito) return;
    if (info.menuItemId === "vaultee-generate") void runGenerateFlow(tab);
    else if (info.menuItemId === "vaultee-save") void runSaveFlow(tab);
    else if (info.menuItemId === "vaultee-update") void runUpdateFlow(tab);
});
chrome.commands.onCommand.addListener(async (command, tab) => {
    const target = tab?.id !== undefined ? tab : (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
    if (!target || target.incognito) return;
    if (command === "generate-password") void runGenerateFlow(target);
    else if (command === "save-login") void runSaveFlow(target);
    else if (command === "update-login") void runUpdateFlow(target);
});

async function onToolbarFill(tab) {
    // Second toolbar action completes a pending return; repeated clicks while
    // busy are ignored so competing dialogs/fills cannot start.
    if (operation?.state === "awaiting-return") {
        await completePendingReturn(tab);
        return;
    }
    if (operation) return;
    await runLoginLookup(tab);
}

chrome.runtime.onConnect.addListener(port => {
    if (port.name === "login-selection") {
        if (!chooser || chooser.port || port.sender?.id !== chrome.runtime.id ||
            port.sender.url !== chrome.runtime.getURL("accounts.html")) {
            port.disconnect();
            return;
        }
        const current = chooser;
        current.port = port;
        port.onDisconnect.addListener(() => {
            // Before a valid choice, popup close cancels. After a valid
            // choice, closing the popup to approve in Desktop must not cancel
            // the selected operation.
            if (!current.chosen) current.selectionLifetime.abort();
            if (chooser === current) chooser.port = undefined;
        });
        port.onMessage.addListener(message => {
            if (current.chosen || !message || Object.keys(message).length !== 2 ||
                message.kind !== "select" || !current.choices.some(choice => choice.handle === message.handle)) {
                current.selectionLifetime.abort();
                return;
            }
            current.chosen = true;
            current.choices = [];
            current.resolve(message.handle);
        });
        port.postMessage({ kind: "choices", origin: current.origin, choices: current.choices });
        return;
    }
    if (port.name === "save-confirm") {
        if (!saver || saver.port || port.sender?.id !== chrome.runtime.id ||
            port.sender.url !== chrome.runtime.getURL("save-confirm.html")) {
            port.disconnect();
            return;
        }
        const current = saver;
        current.port = port;
        port.onDisconnect.addListener(() => {
            if (!current.decided) current.lifetime.abort();
            if (saver === current) saver.port = undefined;
        });
        port.onMessage.addListener(message => {
            if (current.decided || !message || Object.keys(message).length !== 2 ||
                message.kind !== "confirm" || typeof message.ok !== "boolean") {
                current.lifetime.abort();
                return;
            }
            current.decided = true;
            current.resolve(message.ok);
        });
        port.postMessage({ kind: "proposal", origin: current.origin, username: current.username });
        return;
    }
    if (labActive || port.name !== "synthetic-status" || port.sender?.id !== chrome.runtime.id ||
        port.sender.url !== chrome.runtime.getURL("lab.html")) {
        port.disconnect();
        return;
    }
    labActive = true;
    const lifetime = new AbortController();
    port.onDisconnect.addListener(() => { lifetime.abort(); });
    void runLab(port, lifetime.signal).finally(() => { labActive = false; });
});

async function runLoginLookup(tab) {
    if (operation || !Number.isInteger(tab.id) || tab.incognito) return;
    // Claim the operation synchronously, before any await, so a duplicate
    // toolbar event cannot interleave a second run.
    const operationLifetime = new AbortController();
    operation = { state: "starting", tabId: tab.id, windowId: tab.windowId, url: tab.url, lifetime: operationLifetime };
    const mine = operation;
    try {
        if (!await readDesktopPin()) {
            await chrome.runtime.openOptionsPage();
            return;
        }
        const operationSignal = AbortSignal.any([operationLifetime.signal, AbortSignal.timeout(180000)]);
        operation.state = "selecting";
        const pending = await armDesktopFill(tab, operationSignal);
        if (!pending) throw new Error("Selection canceled");
        operation.pending = pending;
        operation.origin = pending.origin;
        operation.documentId = pending.documentId;
        const selectionLifetime = new AbortController();
        const selectionSignal = AbortSignal.any([pending.signal, selectionLifetime.signal, AbortSignal.timeout(60000)]);
        const native = new NativeFrames(AbortSignal.any([operationSignal, pending.signal]));
        try {
            operation.state = "selecting";
            const context = Object.freeze({ tabId: pending.tabId, frameId: 0, documentId: pending.documentId, origin: pending.origin });
            const result = await selectPairedLogin(native, chrome.runtime.id, context,
                choices => chooseAccount(choices, pending.origin, selectionLifetime, selectionSignal, tab.windowId),
                AbortSignal.any([selectionSignal, pending.signal]));
            operationSignal.throwIfAborted();
            pending.signal.throwIfAborted();
            // Report to the still-open chooser (if any) before transitioning;
            // the popup may already be closed for desktop approval.
            try { chooser?.port?.postMessage({ kind: "result", result }); } catch { }
            if (chooser) chooser.choices = [];
            // Desktop responded. Keep exact tab/document/origin binding while
            // Desktop is foreground; do not require browser focus yet.
            if (!await isSameTabDuringApproval(pending)) throw new Error("Selection canceled");
            operation.state = "awaiting-return";
            operation.result = result;
            operation.returnDeadline = Date.now() + 30000;
            operation.complete = async () => (await validateDesktopReturn(pending)) ? (result === "NO_MATCH" ? "0" : "OK") : null;
            chooser = undefined;
            await chrome.action.setBadgeText({ tabId: pending.tabId, text: result === "NO_MATCH" ? "0" : ">" }).catch(() => {});
            // Pending state retains binding only (plus nonsensitive result).
            // Ciphertext for the future credential path must stay in privileged
            // memory and be decrypted only after final validation on return.
            return;
        } finally {
            native.close();
        }
    } catch {
        await cancelOperation(tab.id, "X", mine);
    } finally {
        // Awaiting-return persists for the explicit second toolbar action;
        // every other terminal path clears pending references immediately.
        // Only the owning run may clear, so a settling run can never cancel
        // a successor that already claimed the operation.
        if (operation === mine && operation?.state !== "awaiting-return") {
            await cancelOperation(tab.id, undefined, mine);
        }
    }
}

async function completePendingReturn(tab) {
    const current = operation;
    if (!current || current.state !== "awaiting-return" || !current.pending) return;
    // Late/duplicate completions, wrong tab, or expired return window fail.
    if (tab.id !== current.tabId || tab.windowId !== current.windowId ||
        Date.now() > current.returnDeadline) {
        await cancelOperation(current.tabId, "X", current);
        return;
    }
    current.state = "filling";
    try {
        current.pending.signal.throwIfAborted();
        const badge = await current.complete();
        if (!badge) throw new Error("Selection canceled");
        await chrome.action.setBadgeText({ tabId: current.tabId, text: badge }).catch(() => {});
    } catch {
        await chrome.action.setBadgeText({ tabId: current.tabId, text: "X" }).catch(() => {});
    } finally {
        clearOperation(current);
    }
}

async function cancelOperation(tabId, badge, owner) {
    const current = operation;
    if (owner !== undefined && current !== owner) return;
    operation = undefined;
    chooser = undefined;
    saver = undefined;
    try {
        if (current?.pending) await cancelDesktopFill(current.pending);
    } catch { }
    try { current?.native?.close(); } catch { }
    try { current?.lifetime.abort(); } catch { }
    if (badge && Number.isInteger(tabId)) {
        await chrome.action.setBadgeText({ tabId, text: badge }).catch(() => {});
    }
}

function clearOperation(owner) {
    const current = operation;
    if (owner !== undefined && current !== owner) return;
    operation = undefined;
    chooser = undefined;
    saver = undefined;
    try { current?.native?.close(); } catch { }
    try { current?.lifetime.abort(); } catch { }
}

function chooseAccount(choices, origin, selectionLifetime, signal, windowId) {
    return new Promise((resolve, reject) => {
        signal.throwIfAborted();
        if (chooser) throw new Error("Account chooser busy");
        const entry = { choices, resolve, origin, selectionLifetime, chosen: false, port: undefined };
        chooser = entry;
        if (operation) operation.state = "selecting";
        signal.addEventListener("abort", () => reject(new Error("Selection canceled")), { once: true });
        void (async () => {
            await chrome.action.setPopup({ popup: "accounts.html" });
            try { await chrome.action.openPopup({ windowId }); }
            finally { await chrome.action.setPopup({ popup: "" }); }
        })().catch(() => selectionLifetime.abort());
    }).then(handle => {
        // A valid choice moves to waiting-desktop; the popup may now close
        // for desktop approval without canceling the operation.
        if (operation) operation.state = "waiting-desktop";
        return handle;
    });
}

// Explicit save consent in extension-owned UI. Shows origin and username
// only, never the password. Closing before deciding cancels.
function consentSave(origin, username, lifetime, signal, windowId) {
    return new Promise((resolve, reject) => {
        signal.throwIfAborted();
        if (saver) throw new Error("Save consent busy");
        saver = { origin, username, resolve, lifetime, decided: false, port: undefined };
        signal.addEventListener("abort", () => reject(new Error("Selection canceled")), { once: true });
        void (async () => {
            await chrome.action.setPopup({ popup: "save-confirm.html" });
            try { await chrome.action.openPopup({ windowId }); }
            finally { await chrome.action.setPopup({ popup: "" }); }
        })().catch(() => lifetime.abort());
    });
}

function claimOperation(tab) {
    if (operation || !Number.isInteger(tab.id) || tab.incognito) return null;
    const lifetime = new AbortController();
    operation = { state: "starting", tabId: tab.id, windowId: tab.windowId, url: tab.url, lifetime };
    return { lifetime, signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(180000)]), mine: operation };
}

async function runGenerateFlow(tab) {
    const claimed = claimOperation(tab);
    if (!claimed || !await readDesktopPin()) {
        if (claimed) await cancelOperation(tab.id, undefined, claimed.mine);
        else return;
        await chrome.runtime.openOptionsPage();
        return;
    }
    const { lifetime, signal, mine } = claimed;
    try {
        const pending = await armDesktopNewPassword(tab, signal);
        if (!pending) throw new Error("Selection canceled");
        mine.pending = pending;
        mine.state = "waiting-desktop";
        const native = new NativeFrames(AbortSignal.any([signal, pending.signal]));
        mine.native = native;
        try {
            const context = Object.freeze({ tabId: pending.tabId, frameId: 0, documentId: pending.documentId, origin: pending.origin });
            // Default policy: 24 characters, all classes. Per-site policy
            // configuration stays future work; the desktop validates anyway.
            const { result: password, ack } = await generatePairedPassword(native, chrome.runtime.id, context, 24, 0x0F, signal);
            signal.throwIfAborted();
            pending.signal.throwIfAborted();
            if (!await isSameTabDuringApproval(pending)) throw new Error("Selection canceled");
            mine.state = "awaiting-return";
            mine.returnDeadline = Date.now() + 30000;
            let secret = password;
            mine.complete = async () => {
                const filled = await completeDesktopNewPassword(pending, secret);
                secret = null;
                try { await ack(filled); } catch { }
                return filled ? "OK" : null;
            };
            await chrome.action.setBadgeText({ tabId: pending.tabId, text: ">" }).catch(() => {});
            return;
        } catch (error) {
            native.close();
            throw error;
        }
    } catch {
        await cancelOperation(tab.id, "X", mine);
    } finally {
        if (operation === mine && operation?.state !== "awaiting-return") {
            await cancelOperation(tab.id, undefined, mine);
        }
    }
}

async function runSaveFlow(tab) {
    const claimed = claimOperation(tab);
    if (!claimed || !await readDesktopPin()) {
        if (claimed) await cancelOperation(tab.id, undefined, claimed.mine);
        else return;
        await chrome.runtime.openOptionsPage();
        return;
    }
    const { lifetime, signal, mine } = claimed;
    try {
        mine.state = "selecting";
        const candidate = await captureSaveCandidate(tab);
        if (!candidate) throw new Error("Selection canceled");
        const consentLifetime = new AbortController();
        const consentSignal = AbortSignal.any([signal, consentLifetime.signal, AbortSignal.timeout(60000)]);
        const ok = await consentSave(candidate.origin, candidate.username, consentLifetime, consentSignal, tab.windowId);
        saver = undefined;
        if (!ok) throw new Error("Selection canceled");
        mine.state = "waiting-desktop";
        const native = new NativeFrames(signal);
        try {
            const passwordBytes = new TextEncoder().encode(candidate.password);
            try {
                const context = Object.freeze({ tabId: candidate.tabId, frameId: 0, documentId: candidate.documentId, origin: candidate.origin });
                const result = await savePairedLogin(native, chrome.runtime.id, context,
                    new URL(candidate.origin).hostname, candidate.username, passwordBytes, signal);
                signal.throwIfAborted();
                await chrome.action.setBadgeText({ tabId: tab.id, text: result === "SAVED" ? "OK" : "!" }).catch(() => {});
            } finally { passwordBytes.fill(0); }
        } finally {
            native.close();
        }
        clearOperation(mine);
    } catch {
        await cancelOperation(tab.id, "X", mine);
    } finally {
        if (operation === mine) await cancelOperation(tab.id, undefined, mine);
    }
}

async function runUpdateFlow(tab) {
    const claimed = claimOperation(tab);
    if (!claimed || !await readDesktopPin()) {
        if (claimed) await cancelOperation(tab.id, undefined, claimed.mine);
        else return;
        await chrome.runtime.openOptionsPage();
        return;
    }
    const { lifetime, signal, mine } = claimed;
    try {
        mine.state = "selecting";
        const candidate = await captureChangeCandidate(tab);
        if (!candidate) throw new Error("Selection canceled");
        const pending = await bindDesktopContext(tab, signal);
        if (!pending) throw new Error("Selection canceled");
        mine.pending = pending;
        mine.state = "waiting-desktop";
        const selectionLifetime = new AbortController();
        const selectionSignal = AbortSignal.any([pending.signal, selectionLifetime.signal, AbortSignal.timeout(60000)]);
        const native = new NativeFrames(AbortSignal.any([signal, pending.signal]));
        try {
            const context = Object.freeze({ tabId: pending.tabId, frameId: 0, documentId: pending.documentId, origin: pending.origin });
            const passwordBytes = new TextEncoder().encode(candidate.password);
            let result;
            try {
                result = await updatePairedLogin(native, chrome.runtime.id, context, passwordBytes,
                    choices => chooseAccount(choices, pending.origin, selectionLifetime, selectionSignal, tab.windowId),
                    AbortSignal.any([selectionSignal, pending.signal]));
            } finally { passwordBytes.fill(0); }
            signal.throwIfAborted();
            await chrome.action.setBadgeText({ tabId: tab.id, text: result === "UPDATED" ? "OK" : result === "NO_MATCH" ? "0" : "!" }).catch(() => {});
        } finally {
            native.close();
        }
        clearOperation(mine);
    } catch {
        await cancelOperation(tab.id, "X", mine);
    } finally {
        if (operation === mine) await cancelOperation(tab.id, undefined, mine);
    }
}

async function runLab(port, signal) {
    try {
        const saved = await readDesktopPin();
        const identity = saved ?? await createPendingIdentity();
        signal.throwIfAborted();
        const request = awaitMessage(port, AbortSignal.any([signal, AbortSignal.timeout(120000)]));
        port.postMessage({ kind: "identity", profile: encode(identity.profileId), point: encode(identity.publicPoint), paired: saved !== null });
        const message = await request;
        if (Object.keys(message).length === 1 && message.kind === "reset" && saved) {
            await clearDesktopPin();
            if (!signal.aborted) port.postMessage({ kind: "reset" });
            return;
        }
        const pair = message.kind === "pair" && !saved && Object.keys(message).length === 2;
        const pairedStatus = message.kind === "status" && saved && Object.keys(message).length === 1;
        const manual = message.kind === "status" && !saved && Object.keys(message).length === 2 &&
            typeof message.pin === "string" && message.pin.length === 87;
        if (!pair && !pairedStatus && !manual) throw new Error("Invalid status lab request");
        const connectionSignal = AbortSignal.any([signal, AbortSignal.timeout(pair ? 120000 : 10000)]);
        const native = new NativeFrames(connectionSignal);
        try {
            if (pair) {
                const secret = decodePairingCode(message.code);
                message.code = "";
                await pairWithDesktop(native, chrome.runtime.id, identity, secret, async fingerprint => {
                    const response = awaitMessage(port, connectionSignal);
                    port.postMessage({ kind: "confirm", fingerprint: hex(fingerprint) });
                    const approval = await response;
                    return Object.keys(approval).length === 2 && approval.kind === "approve" && approval.ok === true;
                }, connectionSignal);
            } else if (pairedStatus) {
                await requestPairedStatus(native, chrome.runtime.id);
            } else {
                await requestSyntheticStatus(native, chrome.runtime.id, identity.profileId, identity, identity.publicPoint, message.pin);
            }
            connectionSignal.throwIfAborted();
            port.postMessage({ kind: "result", ok: true, pairedNow: pair });
        } finally {
            native.close();
        }
    } catch {
        if (!signal.aborted) port.postMessage({ kind: "result", ok: false });
    }
}

function hex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
}

function decodePairingCode(raw) {
    if (typeof raw !== "string" || raw.length > 40) throw new Error("Invalid pairing code");
    const code = raw.replaceAll("-", "");
    const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const output = new Uint8Array(16);
    try {
        if (code.length !== 26 || alphabet.indexOf(code[0]) < 0 || alphabet.indexOf(code[0]) > 7)
            throw new Error("Invalid pairing code");
        let accumulator = 0, buffered = -2, position = 0;
        for (const character of code) {
            const value = alphabet.indexOf(character);
            if (value < 0) throw new Error("Invalid pairing code");
            accumulator = (accumulator << 5) | value;
            buffered += 5;
            if (buffered >= 8) {
                buffered -= 8;
                output[position++] = accumulator >>> buffered;
            }
        }
        return output;
    } catch (error) {
        output.fill(0);
        throw error;
    }
}

function awaitMessage(port, signal) {
    return new Promise((resolve, reject) => {
        signal.throwIfAborted();
        function finish(message) {
            port.onMessage.removeListener(finish);
            signal.removeEventListener("abort", cancel);
            if (message && typeof message === "object" && !Array.isArray(message)) resolve(message);
            else reject(new Error("Invalid status request"));
        }
        function cancel() { finish(null); }
        port.onMessage.addListener(finish);
        signal.addEventListener("abort", cancel, { once: true });
    });
}

class NativeFrames {
    #port;
    #signal;
    #closed = false;
    #queued = [];
    #waiting;

    constructor(signal) {
        signal.throwIfAborted();
        this.#signal = signal;
        this.#port = chrome.runtime.connectNative("com.vaultee.browser_dev");
        this.#port.onDisconnect.addListener(() => {
            void chrome.runtime.lastError;
            this.close();
        });
        this.#port.onMessage.addListener(frame => {
            if (this.#waiting) {
                const { resolve } = this.#waiting;
                this.#waiting = undefined;
                resolve(frame);
            } else if (this.#queued.length < 2) {
                this.#queued.push(frame);
            } else {
                this.close();
            }
        });
        signal.addEventListener("abort", this.close, { once: true });
    }

    send(frame) {
        this.#signal.throwIfAborted();
        if (this.#closed) throw new Error("Native connection closed");
        this.#port.postMessage(frame);
    }

    async read() {
        this.#signal.throwIfAborted();
        if (this.#closed || this.#waiting) throw new Error("Native connection closed or busy");
        if (this.#queued.length) return this.#queued.shift();
        return new Promise((resolve, reject) => { this.#waiting = { resolve, reject }; });
    }

    close = () => {
        if (this.#closed) return;
        this.#closed = true;
        this.#signal.removeEventListener("abort", this.close);
        this.#queued.length = 0;
        const waiter = this.#waiting;
        this.#waiting = undefined;
        waiter?.reject(new Error("Native connection closed"));
        this.#port.disconnect();
    };
}
