"use strict";

function unpack(encoded) {
    return Uint8Array.from(atob(encoded.replaceAll("-", "+").replaceAll("_", "/")), ch => ch.charCodeAt(0));
}

function concat(...parts) {
    const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        bytes.set(part, offset);
        offset += part.length;
    }
    return bytes;
}

function domain(label) {
    return new TextEncoder().encode(`Vaultee Browser v1/${label}\0`);
}

function expect(condition) {
    if (!condition) throw new Error("Interoperability assertion failed");
}

function equal(left, right) {
    return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

async function checkFixture(fixture) {
    const client = unpack(fixture.clientHello);
    const server = unpack(fixture.serverHello);
    const clientProof = unpack(fixture.clientProof);
    const serverProof = unpack(fixture.serverProof);
    const pairing = client[0] === 2;
    expect(client.length === 211 && server.length === 179 && (pairing || client[0] === 1) && server[0] === client[0]);
    const sid = server.slice(1, 17);
    const helloHash = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(domain("hello"), client, server)));
    let pairingMaterial;
    if (pairing) {
        const secret = unpack(fixture.pairingSecret);
        try {
            expect(secret.length === 16);
            pairingMaterial = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey", "deriveBits"]);
        } finally {
            secret.fill(0);
        }
    }

    async function verify(point, role, proof) {
        expect(proof.length === (pairing ? 96 : 64));
        const signature = proof.slice(0, 64);
        if (pairing) {
            const params = { name: "HKDF", hash: "SHA-256", salt: helloHash, info: concat(domain("pairing proof key"), [role]) };
            const mac = await crypto.subtle.deriveKey(params, pairingMaterial,
                { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["verify"]);
            if (!await crypto.subtle.verify("HMAC", mac, proof.slice(64), concat(domain("pairing proof"), [role], helloHash, signature))) {
                return false;
            }
        }
        const key = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature,
            concat(domain("identity proof"), [role], helloHash));
    }

    expect(await verify(client.slice(49, 114), 1, clientProof));
    expect(await verify(server.slice(17, 82), 2, serverProof));
    expect(!await verify(server.slice(17, 82), 1, serverProof));

    const transcript = new Uint8Array(await crypto.subtle.digest("SHA-256",
        concat(domain("transcript"), helloHash, serverProof, clientProof)));
    const salt = pairing ? new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256",
        salt: transcript, info: domain("pairing salt") }, pairingMaterial, 256)) : transcript;
    const ecdh = { name: "ECDH", namedCurve: "P-256" };
    const encodedPrivate = unpack(fixture.ephemeralPrivateKey);
    let privateKey;
    try {
        privateKey = await crypto.subtle.importKey("pkcs8", encodedPrivate, ecdh, false, ["deriveBits"]);
    } finally {
        encodedPrivate.fill(0);
    }
    const publicKey = await crypto.subtle.importKey("raw", server.slice(82, 147), ecdh, false, []);
    const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
    let material;
    try {
        material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);
    } finally {
        secret.fill(0);
    }

    async function decrypt(frame, confirmation, corruptTag = false) {
        const keyType = confirmation ? "confirmation" : "traffic";
        const hkdf = label => ({ name: "HKDF", hash: "SHA-256", salt, info: concat(domain(label), [2]) });
        const key = await crypto.subtle.deriveKey(hkdf(`${keyType} key`), material,
            { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
        const iv = await crypto.subtle.deriveBits(hkdf(`${keyType} nonce`), material, 96);
        const additionalData = concat(domain("frame"), [2, confirmation ? 1 : 2], sid, new Uint8Array(8));
        const tag = unpack(frame.tag);
        if (corruptTag) tag[0] ^= 1;
        return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData, tagLength: 128 },
            key, concat(unpack(frame.ct), tag)));
    }

    try {
        expect(equal(await decrypt(fixture.finished, true), concat(transcript, [2])));
        if (pairing) {
            expect(fixture.status === null);
        } else {
            expect(equal(await decrypt(fixture.status, false), [129]));
        }
        let rejected = false;
        try {
            await decrypt(fixture.finished, true, true);
        } catch (error) {
            rejected = error.name === "OperationError";
        }
        expect(rejected);
    } finally {
        if (pairing) salt.fill(0);
    }
}

const result = document.getElementById("result");
async function checkForms(browserOrigin) {
    await import(globalThis.loginModule);
    const { findLoginFields, rememberLoginTarget, findNewPasswordFields, readSaveCandidate } = globalThis.vaulteeLoginTarget;
    const origin = "https://example.test";
    const fixture = document.createElement("div");
    document.body.append(fixture);
    const safe = '<form method="post" action="https://example.test/login"><input autocomplete="username"><input type="password" autocomplete="current-password"></form>';
    const register = '<form method="post" action="https://example.test/register"><input autocomplete="username"><input type="password" autocomplete="new-password"><input type="password" autocomplete="new-password"></form>';
    const change = '<form method="post" action="https://example.test/change"><input autocomplete="username"><input type="password" autocomplete="current-password"><input type="password" autocomplete="new-password"></form>';
    const generation = [
        [register, "registration"],
        [change, "change"],
        [register.replace('autocomplete="new-password"><input', 'autocomplete="new-password" disabled><input'), null],
        [change.replace('autocomplete="current-password"', 'autocomplete="current-password"><input type="password" autocomplete="current-password"'), null],
        [change.replace('autocomplete="new-password"', 'autocomplete="new-password"><input type="password" autocomplete="new-password"><input type="password" autocomplete="new-password"'), null],
        [register.replace('autocomplete="username"', 'autocomplete="username"><input type="password"'), null],
        [register.replace('autocomplete="new-password"', 'autocomplete="one-time-code"'), null],
        [register.replace('https://example.test/register', 'https://example.test.evil.test/register'), null],
        [register.replace('method="post"', 'method="get"'), null],
        [register + change, null],
        [safe, null]
    ];
    try {
        for (const [index, [markup, kind]] of generation.entries()) {
            fixture.innerHTML = markup;
            const found = findNewPasswordFields(document, origin, browserOrigin);
            if ((found?.kind ?? null) !== kind) throw new Error("Generation fixture " + index + " did not match");
        }
        fixture.innerHTML = safe.replace('autocomplete="current-password"', 'autocomplete="current-password" value="captured-secret"').replace('autocomplete="username"', 'autocomplete="username" value="captured-user"');
        const candidate = readSaveCandidate(document, origin, browserOrigin);
        expect(candidate !== null && candidate.username === "captured-user" && candidate.password === "captured-secret");
        fixture.innerHTML = safe;
        expect(readSaveCandidate(document, origin, browserOrigin) === null);
        fixture.innerHTML = safe + safe;
        expect(readSaveCandidate(document, origin, browserOrigin) === null);
    } finally {
        fixture.innerHTML = "";
    }
    const cases = [
        [safe, true],
        [safe.replace('example.test/login', 'example.test:8443/login'), false],
        [safe.replace('example.test/login', 'example.test.evil.test/login'), false],
        [safe.replace('example.test/login', 'ex%61mple.test/login'), false],
        [safe.replace('https://', 'http://'), false],
        [safe.replace('https://example.test/login', '//example.test/login'), false],
        [safe.replace('method="post"', 'method="get"'), false],
        [safe.replace('method="post"', 'method="post" target="_blank"'), false],
        [safe.replace('current-password', 'new-password'), false],
        [safe.replace('type="password"', 'type="password" style="visibility:hidden"'), false],
        [safe.replace('type="password"', 'type="password" style="opacity:0"'), false],
        [safe.replace('type="password"', 'type="password" disabled'), false],
        [safe.replace('type="password"', 'type="password" readonly'), false],
        [safe.replace('</form>', '<input type="password" autocomplete="new-password"></form>'), false],
        [safe.replace('</form>', '<input type="image" formaction="https://other.test"></form>'), false],
        [safe.replace('<form ', '<form id="login" ') + '<button form="login" formaction="https://other.test">Submit</button>', false],
        [safe + safe, false],
        [safe.replace('<input autocomplete="username">', '<input autocomplete="username" name="elements">'), true]
    ];
    try {
        for (const [index, [markup, allowed]] of cases.entries()) {
            fixture.innerHTML = markup;
            const fields = findLoginFields(document, origin, browserOrigin);
            if (Boolean(fields) !== allowed) throw new Error("Form fixture " + index + " did not match");
            expect(rememberLoginTarget(document, origin, browserOrigin) === null);
        }
    } finally {
        fixture.remove();
    }
}

async function run() {
    await import(globalThis.originModule);
    const browserOrigin = globalThis.vaulteeBrowserOrigin;
    expect(globalThis.originVectors.length > 0);
    for (const [index, [input, desktopExpected, expected = desktopExpected]] of globalThis.originVectors.entries()) {
        const actual = browserOrigin(input);
        // Any platform divergence in the fixture must fail closed on Desktop.
        expect(expected === desktopExpected || desktopExpected === null);
        if (actual !== expected || (actual !== null && browserOrigin(actual) !== actual))
            throw new Error("Origin vector " + index + " did not match");
    }
    expect(browserOrigin("https://example.test/" + "a".repeat(2048)) === null);
    const { encodeLookup, decodeLookupReply, encodeSelection, decodeSelectionReply, decodeFillReply, encodeCompletion } = await import(globalThis.lookupModule);
    const id = new Uint8Array(16);
    const encoder = new TextEncoder();
    const expectedLookup = concat([2], id, [0, 0, 0, 7, 3], encoder.encode("abc"), [0, 20], encoder.encode("https://example.test"));
    expect(equal(encodeLookup({ tabId: 7, frameId: 0, documentId: "abc", origin: "https://example.test" }, id, browserOrigin),
        expectedLookup));
    const reply = concat([130], id, [1], new Uint8Array(16), [0, 4], encoder.encode("Demo"), [0, 4], encoder.encode("user"));
    const choices = decodeLookupReply(reply, id);
    expect(choices.length === 1 && choices[0].handle === "0".repeat(32) && choices[0].name === "Demo" && choices[0].username === "user");
    const context = { tabId: 7, frameId: 0, documentId: "abc", origin: "https://example.test" };
    const selection = encodeSelection(context, id, "0".repeat(32), browserOrigin);
    expect(equal(selection, concat([3], expectedLookup.subarray(1), new Uint8Array(16))));
    expect(decodeSelectionReply(concat([131], id, [1]), id) === "SECURITY_REVIEW_REQUIRED");
    const fill = concat([131], id, [0, 0, 4], encoder.encode("user"), [0, 4], encoder.encode("pAss"));
    const filled = decodeFillReply(fill, id);
    expect(filled.username === "user" && filled.password === "pAss");
    let metadataRejectedCredential = false;
    try { decodeSelectionReply(fill, id); } catch { metadataRejectedCredential = true; }
    expect(metadataRejectedCredential);
    for (const invalid of [fill.slice(0, -1), concat(fill, [0]), concat([131, 1], fill.subarray(2)),
        concat(fill.subarray(0, -4), [0xff, 0xff, 0xff, 0xff])]) {
        let rejected = false;
        try { decodeFillReply(invalid, id); } catch { rejected = true; }
        expect(rejected);
    }
    for (const invalid of [concat([131], id, [0]), concat([131, 1], id.subarray(1), [1]), concat([131], id, [1, 0])]) {
        let rejected = false;
        try { decodeSelectionReply(invalid, id); } catch { rejected = true; }
        expect(rejected);
    }
    for (const invalid of [reply.slice(0, -1), concat(reply, [0]), concat([130, 1], reply.subarray(2))]) {
        let rejected = false;
        try { decodeLookupReply(invalid, id); } catch { rejected = true; }
        expect(rejected);
    }
    expect(equal(encodeCompletion(id, true), concat([4], id, [0])));
    expect(equal(encodeCompletion(id, false), concat([4], id, [1])));
    for (const invalid of [[1, 2, 3], null, "x"]) {
        let rejected = false;
        try { encodeCompletion(invalid, true); } catch { rejected = true; }
        expect(rejected);
    }
    const { encodeGenerate, decodeGenerateReply, encodeSave, decodeSaveReply, encodeUpdate, decodeUpdateReply } = await import(globalThis.commandModule);
    const cmdId = Uint8Array.from({ length: 16 }, (_, n) => n + 1);
    const cmdCtx = { tabId: 7, frameId: 0, documentId: "abc", origin: "https://example.test" };
    const ctxBytes = concat([0, 0, 0, 7, 3], encoder.encode("abc"), [0, 20], encoder.encode("https://example.test"));
    const cmdPw = encoder.encode("pAssword1234");
    expect(equal(encodeGenerate(cmdCtx, cmdId, 24, 0x0F, browserOrigin), concat([5], cmdId, ctxBytes, [24, 15])));
    expect(decodeGenerateReply(concat([133], cmdId, [0, 0, 12], cmdPw), cmdId) === "pAssword1234");
    expect(equal(encodeSave(cmdCtx, cmdId, "Demo", "user", cmdPw, browserOrigin),
        concat([6], cmdId, ctxBytes, [0, 4], encoder.encode("Demo"), [0, 4], encoder.encode("user"), [0, 12], cmdPw)));
    expect(decodeSaveReply(concat([134], cmdId, [0]), cmdId) === "SAVED");
    expect(decodeSaveReply(concat([134], cmdId, [1]), cmdId) === "DUPLICATE_RESELECT");
    expect(equal(encodeUpdate(cmdCtx, cmdId, "48".repeat(16), cmdPw, browserOrigin),
        concat([7], cmdId, ctxBytes, new Uint8Array(16).fill(0x48), [0, 12], cmdPw)));
    expect(decodeUpdateReply(concat([135], cmdId, [0]), cmdId) === "UPDATED");
    expect(decodeUpdateReply(concat([135], cmdId, [1]), cmdId) === "STALE_RESELECT");
    expect(decodeUpdateReply(concat([135], cmdId, [2]), cmdId) === "REJECTED");
    for (const bad of [
        () => encodeGenerate(cmdCtx, cmdId, 11, 0x0F, browserOrigin),
        () => encodeGenerate(cmdCtx, cmdId, 24, 0, browserOrigin),
        () => encodeGenerate(cmdCtx, cmdId, 24, 0x10, browserOrigin),
        () => encodeSave(cmdCtx, cmdId, "Demo", "user", new Uint8Array(0), browserOrigin),
        () => encodeSave(cmdCtx, cmdId, "bad\nname", "user", cmdPw, browserOrigin),
        () => encodeUpdate(cmdCtx, cmdId, "ZZ".repeat(16), cmdPw, browserOrigin),
        () => encodeUpdate(cmdCtx, cmdId, "48".repeat(15), cmdPw, browserOrigin),
        () => decodeGenerateReply(concat([133], cmdId, [0, 0, 4], encoder.encode("shrt")), cmdId),
        () => decodeSaveReply(concat([134], cmdId, [2]), cmdId),
        () => decodeUpdateReply(concat([135], cmdId, [3]), cmdId)]) {
        let rejected = false;
        try { bad(); } catch { rejected = true; }
        expect(rejected);
    }
    await checkForms(browserOrigin);
    const fixtures = globalThis.vaulteeSyntheticFixture;
    expect(Array.isArray(fixtures) && fixtures.length === 2 && fixtures[0].status !== null && fixtures[1].status === null);
    await Promise.all(fixtures.map(checkFixture));
}
run().then(() => {
    result.textContent = "PASS";
}, error => {
    result.textContent = "FAIL";
    result.dataset.reason = error.message;
});
