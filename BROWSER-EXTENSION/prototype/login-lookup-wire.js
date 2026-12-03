const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export const maxLookupReply = 18 + 20 * (16 + 2 + 256 + 2 + 1024);

export function encodeLookup({ tabId, frameId, documentId, origin }, id, normalizeOrigin) {
    if (!(id instanceof Uint8Array) || id.length !== 16 || !Number.isInteger(tabId) || tabId < 0 || tabId > 2147483647 ||
        frameId !== 0 || typeof documentId !== "string" || !/^[a-z0-9-]{1,64}$/i.test(documentId) ||
        typeof origin !== "string" || normalizeOrigin(origin) !== origin) throw invalid();

    const document = textEncoder.encode(documentId);
    const address = textEncoder.encode(origin);
    const result = new Uint8Array(24 + document.length + address.length);
    const view = new DataView(result.buffer);
    result[0] = 2;
    result.set(id, 1);
    view.setInt32(17, tabId);
    result[21] = document.length;
    result.set(document, 22);
    view.setUint16(22 + document.length, address.length);
    result.set(address, 24 + document.length);
    return result;
}

export function decodeLookupReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 || payload.length > maxLookupReply)
        throw invalid();
    let offset = 0;
    function take(size) {
        if (offset + size > payload.length) throw invalid();
        const bytes = payload.subarray(offset, offset + size);
        offset += size;
        return bytes;
    }
    function text(max) {
        const length = take(2);
        const size = length[0] * 256 + length[1];
        if (size > max) throw invalid();
        const value = textDecoder.decode(take(size));
        if (/\p{Cc}/u.test(value)) throw invalid();
        return value;
    }
    if (take(1)[0] !== 130 || !take(16).every((byte, n) => id[n] === byte)) throw invalid();
    const count = take(1)[0];
    if (count > 20) throw invalid();
    const choices = [];
    const seen = new Set();
    for (let i = 0; i < count; i++) {
        const handle = Array.from(take(16), byte => byte.toString(16).padStart(2, "0")).join("");
        if (seen.has(handle)) throw invalid();
        seen.add(handle);
        choices.push({ handle, name: text(256), username: text(1024) });
    }
    if (offset !== payload.length) throw invalid();
    return choices;
}

export function encodeSelection(context, id, handle, normalizeOrigin) {
    if (typeof handle !== "string" || !/^[0-9a-f]{32}$/.test(handle)) throw invalid();
    const lookup = encodeLookup(context, id, normalizeOrigin);
    try {
        const result = new Uint8Array(lookup.length + 16);
        result.set(lookup);
        result[0] = 3;
        for (let i = 0; i < 16; i++) result[lookup.length + i] = parseInt(handle.slice(i * 2, i * 2 + 2), 16);
        return result;
    } finally { lookup.fill(0); }
}

export function decodeSelectionReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 ||
        payload.length !== 18 || payload[0] !== 131 || payload[17] !== 1 ||
        !payload.subarray(1, 17).every((byte, n) => id[n] === byte)) throw invalid();
    return "SECURITY_REVIEW_REQUIRED";
}

// Bounded encrypted completion acknowledgment, sent at sequence 2 after a
// selection response (sequence 1). Operation 4, selection request ID (16
// bytes), result byte (0 applied, 1 not-applied). Desktop waits ~30s, then
// closes; missing/invalid acks close and discard. The review-gate path sends
// not-applied immediately since it writes nothing; a future credential path
// must defer this until applied/not-applied is known after return validation.
export function encodeCompletion(selectionId, applied) {
    if (!(selectionId instanceof Uint8Array) || selectionId.length !== 16 ||
        typeof applied !== "boolean") throw invalid();
    const result = new Uint8Array(18);
    result[0] = 4;
    result.set(selectionId, 1);
    result[17] = applied ? 0 : 1;
    return result;
}

// The status/metadata decoder above deliberately cannot return credentials.
// This decoder is prepared for the reviewed fill path and is not called by it yet.
export const maxFillReply = 22 + 1024 + 16384;
export function decodeFillReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 ||
        payload.length < 23 || payload.length > maxFillReply || payload[0] !== 131 || payload[17] !== 0 ||
        !payload.subarray(1, 17).every((byte, n) => id[n] === byte)) throw invalid();
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const userLength = view.getUint16(18);
    if (userLength > 1024 || payload.length < 22 + userLength) throw invalid();
    const passwordLength = view.getUint16(20 + userLength);
    if (!passwordLength || passwordLength > 16384 || payload.length !== 22 + userLength + passwordLength) throw invalid();
    const username = textDecoder.decode(payload.subarray(20, 20 + userLength));
    if (/\p{Cc}/u.test(username)) throw invalid();
    const password = textDecoder.decode(payload.subarray(22 + userLength));
    return { username, password };
}

function invalid() { return new Error("Invalid browser login lookup message"); }
