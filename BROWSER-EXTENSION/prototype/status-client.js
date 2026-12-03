import { commitDesktopPin, readDesktopPin } from "./pairing-store.js";
import { encodeLookup, decodeLookupReply, maxLookupReply, encodeSelection, decodeSelectionReply, encodeCompletion } from "./login-lookup-wire.js";
import { encodeGenerate, decodeGenerateReply, encodeSave, decodeSaveReply, encodeUpdate, decodeUpdateReply, maxCommandReply } from "./phase3-wire.js";
import "./browser-origin.js";

const encoder = new TextEncoder();

export function encode(bytes) {
    return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decode(text, size) {
    require(typeof text === "string" && text.length === Math.ceil(size * 4 / 3) && /^[A-Za-z0-9_-]+$/.test(text));
    const bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), ch => ch.charCodeAt(0));
    require(bytes.length === size && encode(bytes) === text);
    return bytes;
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

function domain(label) { return encoder.encode(`Vaultee Browser v1/${label}\0`); }

function require(condition) {
    if (!condition) throw new Error("Synthetic status channel rejected the message");
}

function equal(left, right) {
    return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function validateEnvelope(frame, kind, properties) {
    require(frame && typeof frame === "object" && frame.v === 1 && frame.kind === kind &&
        Object.keys(frame).length === properties.length + 2 && properties.every(key => Object.hasOwn(frame, key)));
}

async function readHandshake(connection, kind, size) {
    const frame = await connection.read();
    validateEnvelope(frame, kind, ["b"]);
    return decode(frame.b, size);
}

export async function requestSyntheticStatus(connection, extensionId, profile, identity, identityPoint, pinnedPoint) {
    const channel = await authenticate(connection, extensionId, profile, identity.privateKey, identityPoint, decode(pinnedPoint, 65));
    await channel.send(1, 0);
    await channel.expect(129, 0);
}

export async function requestPairedStatus(connection, extensionId) {
    const identity = await readDesktopPin();
    require(identity !== null);
    const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
        identity.publicPoint, identity.desktopPoint);
    await channel.send(1, 0);
    await channel.expect(129, 0);
}

export async function lookupPairedLogins(connection, extensionId, context) {
    const identity = await readDesktopPin();
    require(identity !== null);
    const id = crypto.getRandomValues(new Uint8Array(16));
    const request = encodeLookup(context, id, globalThis.vaulteeBrowserOrigin);
    try {
        const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
            identity.publicPoint, identity.desktopPoint);
        await channel.sendBytes(request);
        const response = await channel.receiveBytes(maxLookupReply);
        try { return decodeLookupReply(response, id); }
        finally { response.fill(0); }
    }
    finally { request.fill(0); }
}

// The caller supplies a chooser in extension-owned UI. Metadata never goes to
// the content script. Closing the chooser must abort its connection signal.
export async function selectPairedLogin(connection, extensionId, context, choose, signal) {
    const identity = await readDesktopPin();
    require(identity !== null);
    signal.throwIfAborted();
    const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
        identity.publicPoint, identity.desktopPoint);
    const lookupId = crypto.getRandomValues(new Uint8Array(16));
    const lookup = encodeLookup(context, lookupId, globalThis.vaulteeBrowserOrigin);
    let choices;
    try {
        await channel.sendBytes(lookup, 0);
        const response = await channel.receiveBytes(maxLookupReply, 0);
        try { choices = decodeLookupReply(response, lookupId); }
        finally { response.fill(0); }
    } finally { lookup.fill(0); }
    signal.throwIfAborted();
    if (choices.length === 0) return "NO_MATCH";
    const handle = await choose(choices);
    signal.throwIfAborted();
    require(choices.some(choice => choice.handle === handle));
    const selectionId = crypto.getRandomValues(new Uint8Array(16));
    require(!equal(lookupId, selectionId));
    const selection = encodeSelection(context, selectionId, handle, globalThis.vaulteeBrowserOrigin);
    try {
        await channel.sendBytes(selection, 1);
        const response = await channel.receiveBytes(18, 1);
        let result;
        try {
            signal.throwIfAborted();
            result = decodeSelectionReply(response, selectionId);
        } finally { response.fill(0); }
        // The review-gate response carries no credential and writes nothing,
        // so acknowledge not-applied immediately at the next counter. A future
        // credential response must instead defer this until the caller knows
        // applied/not-applied after returning to the website.
        const ack = encodeCompletion(selectionId, false);
        try {
            await channel.sendBytes(ack, 2);
        } finally { ack.fill(0); }
        signal.throwIfAborted();
        return result;
    } finally { selection.fill(0); }
}

// Phase 3 commands, one per fresh authenticated connection. Generate returns
// a deferred ack so the caller can fill on return before acknowledging;
// save and update write nothing to the DOM and acknowledge once their
// terminal result is processed. The product desktop never opts into these
// commands until independent review.
export async function generatePairedPassword(connection, extensionId, context, length, classMask, signal) {
    const request = encodeGenerate(context, crypto.getRandomValues(new Uint8Array(16)), length, classMask, globalThis.vaulteeBrowserOrigin);
    try {
        return await requestCommand(connection, extensionId, signal, request,
            (response, id) => decodeGenerateReply(response, id), maxCommandReply);
    } finally { request.fill(0); }
}

export async function savePairedLogin(connection, extensionId, context, name, username, password, signal) {
    const request = encodeSave(context, crypto.getRandomValues(new Uint8Array(16)), name, username, password, globalThis.vaulteeBrowserOrigin);
    try {
        const { result, ack } = await requestCommand(connection, extensionId, signal, request,
            (response, id) => decodeSaveReply(response, id), 18);
        await ack(true);
        return result;
    } finally { request.fill(0); }
}

// Update selects on its lookup connection: lookup at sequence 0 selects the
// record through the caller's extension-UI chooser, then the update request
// (handle plus new password) goes at sequence 1 and the deferred ack at 2.
export async function updatePairedLogin(connection, extensionId, context, password, choose, signal) {
    const identity = await readDesktopPin();
    require(identity !== null);
    signal.throwIfAborted();
    const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
        identity.publicPoint, identity.desktopPoint);
    const lookupId = crypto.getRandomValues(new Uint8Array(16));
    const lookup = encodeLookup(context, lookupId, globalThis.vaulteeBrowserOrigin);
    let choices;
    try {
        await channel.sendBytes(lookup, 0);
        const response = await channel.receiveBytes(maxLookupReply, 0);
        try { choices = decodeLookupReply(response, lookupId); }
        finally { response.fill(0); }
    } finally { lookup.fill(0); }
    signal.throwIfAborted();
    if (choices.length === 0) return "NO_MATCH";
    const handle = await choose(choices);
    signal.throwIfAborted();
    require(choices.some(choice => choice.handle === handle));
    const updateId = crypto.getRandomValues(new Uint8Array(16));
    require(!equal(lookupId, updateId));
    const update = encodeUpdate(context, updateId, handle, password, globalThis.vaulteeBrowserOrigin);
    try {
        await channel.sendBytes(update, 1);
        const response = await channel.receiveBytes(18, 1);
        let result;
        try {
            signal.throwIfAborted();
            result = decodeUpdateReply(response, updateId);
        } finally { response.fill(0); }
        signal.throwIfAborted();
        const ack = encodeCompletion(updateId, true);
        try {
            await channel.sendBytes(ack, 2);
        } finally { ack.fill(0); }
        signal.throwIfAborted();
        return result;
    } finally { update.fill(0); }
}

async function requestCommand(connection, extensionId, signal, request, decode, maxReply) {
    const identity = await readDesktopPin();
    require(identity !== null);
    signal.throwIfAborted();
    const id = request.slice(1, 17);
    const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
        identity.publicPoint, identity.desktopPoint);
    await channel.sendBytes(request, 0);
    const response = await channel.receiveBytes(maxReply, 0);
    let result;
    try {
        signal.throwIfAborted();
        result = decode(response, id);
    } finally { response.fill(0); }
    let acked = false;
    return {
        result,
        ack: async applied => {
            if (acked) throw new Error("Completion already acknowledged");
            acked = true;
            try {
                signal.throwIfAborted();
                const ack = encodeCompletion(id, applied === true);
                try {
                    await channel.sendBytes(ack, 1);
                } finally { ack.fill(0); }
            } finally { id.fill(0); }
        }
    };
}

// approve resolves only on explicit confirmation in trusted extension UI.
export async function pairWithDesktop(connection, extensionId, identity, secret, approve, signal) {
    require(secret instanceof Uint8Array && secret.length === 16);
    let pairingKey;
    try {
        pairingKey = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);
    } finally {
        secret.fill(0);
    }
    const channel = await authenticate(connection, extensionId, identity.profileId, identity.privateKey,
        identity.publicPoint, null, pairingKey);
    signal.throwIfAborted();
    const fingerprint = new Uint8Array(await crypto.subtle.digest("SHA-256", channel.desktopPoint));
    require(await approve(fingerprint));
    signal.throwIfAborted();
    await channel.send(1, 0);
    await channel.expect(2, 0);
    signal.throwIfAborted();
    await commitDesktopPin(identity, channel.desktopPoint, signal);
    signal.throwIfAborted();
    await channel.send(3, 1);
    await channel.expect(4, 1);
}

async function authenticate(connection, extensionId, profile, privateKey, identityPoint, desktopPin, pairingKey) {
    require(/^[a-p]{32}$/.test(extensionId) && profile.length === 16 && identityPoint.length === 65);
    const mode = pairingKey ? 2 : 1;
    const ecdh = { name: "ECDH", namedCurve: "P-256" };
    const ephemeral = await crypto.subtle.generateKey(ecdh, false, ["deriveBits"]);
    const publicPoint = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
    const client = concat([mode], encoder.encode(extensionId), profile, identityPoint, publicPoint,
        crypto.getRandomValues(new Uint8Array(32)));
    connection.send({ v: 1, kind: "hello", b: encode(client) });

    const desktop = await readHandshake(connection, "hello", 179);
    const desktopPoint = desktop.slice(17, 82);
    require(desktop[0] === mode && (pairingKey || equal(desktopPoint, desktopPin)));
    const sid = desktop.slice(1, 17);
    const serverProof = await readHandshake(connection, "proof", pairingKey ? 96 : 64);
    const helloHash = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(domain("hello"), client, desktop)));
    const algorithm = { name: "ECDSA", hash: "SHA-256" };
    const verifier = await crypto.subtle.importKey("raw", desktopPoint, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const serverSignature = serverProof.subarray(0, 64);
    require(await crypto.subtle.verify(algorithm, verifier, serverSignature, concat(domain("identity proof"), [2], helloHash)));
    if (pairingKey) {
        const key = await pairingMacKey(pairingKey, helloHash, 2, "verify");
        require(await crypto.subtle.verify("HMAC", key, serverProof.subarray(64),
            concat(domain("pairing proof"), [2], helloHash, serverSignature)));
    }
    const clientSignature = new Uint8Array(await crypto.subtle.sign(algorithm, privateKey,
        concat(domain("identity proof"), [1], helloHash)));
    let clientProof = clientSignature;
    if (pairingKey) {
        const key = await pairingMacKey(pairingKey, helloHash, 1, "sign");
        const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key,
            concat(domain("pairing proof"), [1], helloHash, clientSignature)));
        clientProof = concat(clientSignature, mac);
    }
    connection.send({ v: 1, kind: "proof", b: encode(clientProof) });

    const transcript = new Uint8Array(await crypto.subtle.digest("SHA-256",
        concat(domain("transcript"), helloHash, serverProof, clientProof)));
    const remoteEphemeral = await crypto.subtle.importKey("raw", desktop.slice(82, 147), ecdh, false, []);
    const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: remoteEphemeral }, ephemeral.privateKey, 256));
    let material;
    try {
        material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);
    } finally {
        secret.fill(0);
    }

    const salt = pairingKey ? new Uint8Array(await crypto.subtle.deriveBits(
        hkdf(transcript, domain("pairing salt")), pairingKey, 256)) : transcript;
    let send, receive;
    try {
        await sendProtected(connection, await protection(material, salt, sid, true, 1, "encrypt"), sid, true, 0,
            concat(transcript, [1]));
        await expectProtected(connection, await protection(material, salt, sid, true, 2, "decrypt"), sid, true, 0,
            concat(transcript, [2]));
        send = await protection(material, salt, sid, false, 1, "encrypt");
        receive = await protection(material, salt, sid, false, 2, "decrypt");
    } finally {
        if (pairingKey) salt.fill(0);
    }
    return {
        desktopPoint,
        send: (value, seq) => sendProtected(connection, send, sid, false, seq, Uint8Array.of(value)),
        expect: (value, seq) => expectProtected(connection, receive, sid, false, seq, Uint8Array.of(value)),
        sendBytes: (payload, sequence = 0) => sendProtected(connection, send, sid, false, sequence, payload),
        receiveBytes: (limit, sequence = 0) => receiveProtected(connection, receive, sid, false, sequence, limit)
    };
}

function hkdf(salt, info) { return { name: "HKDF", hash: "SHA-256", salt, info }; }

function pairingMacKey(material, transcript, role, usage) {
    return crypto.subtle.deriveKey(hkdf(transcript, concat(domain("pairing proof key"), [role])), material,
        { name: "HMAC", hash: "SHA-256", length: 256 }, false, [usage]);
}

async function protection(material, salt, sid, confirmation, role, usage) {
    const prefix = confirmation ? "confirmation" : "traffic";
    const info = label => concat(domain(label), [role]);
    const key = await crypto.subtle.deriveKey(hkdf(salt, info(`${prefix} key`)), material, { name: "AES-GCM", length: 256 }, false, [usage]);
    const nonce = new Uint8Array(await crypto.subtle.deriveBits(hkdf(salt, info(`${prefix} nonce`)), material, 96));
    return { key, nonce, role };
}

function frameAlgorithm(protection, sid, confirmation, seq) {
    const counter = new Uint8Array(8);
    new DataView(counter.buffer).setBigUint64(0, BigInt(seq));
    const iv = protection.nonce.slice();
    for (let i = 0; i < counter.length; i++) iv[i + 4] ^= counter[i];
    const additionalData = concat(domain("frame"), [protection.role, confirmation ? 1 : 2], sid, counter);
    return { name: "AES-GCM", iv, additionalData, tagLength: 128 };
}

async function sendProtected(connection, protection, sid, confirmation, seq, plaintext) {
    const algorithm = frameAlgorithm(protection, sid, confirmation, seq);
    const { key } = protection;
    const sealed = new Uint8Array(await crypto.subtle.encrypt(algorithm, key, plaintext));
    connection.send({ v: 1, kind: confirmation ? "finished" : "data", sid: encode(sid), seq: String(seq),
        ct: encode(sealed.slice(0, -16)), tag: encode(sealed.slice(-16)) });
}

async function expectProtected(connection, protection, sid, confirmation, seq, expected) {
    const decrypted = await receiveProtected(connection, protection, sid, confirmation, seq, expected.length);
    try { require(equal(decrypted, expected)); }
    finally { decrypted.fill(0); }
}

async function receiveProtected(connection, protection, sid, confirmation, seq, maxLength) {
    const frame = await connection.read();
    validateEnvelope(frame, confirmation ? "finished" : "data", ["sid", "seq", "ct", "tag"]);
    require(frame.sid === encode(sid) && frame.seq === String(seq));
    const algorithm = frameAlgorithm(protection, sid, confirmation, seq);
    const { key } = protection;
    require(typeof frame.ct === "string");
    const size = Math.floor(frame.ct.length * 3 / 4);
    require(size > 0 && size <= maxLength);
    return new Uint8Array(await crypto.subtle.decrypt(algorithm, key,
        concat(decode(frame.ct, size), decode(frame.tag, 16))));
}
