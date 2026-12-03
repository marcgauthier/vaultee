const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export const maxCommandReply = 1 + 16 + 1 + 2 + 128;

// Phase 3 command codecs, mirroring BrowserCommandWire.cs. Each command runs
// on a fresh authenticated connection: request at sequence 0, response at
// sequence 0, completion acknowledgment (op 04 with the command request ID)
// at sequence 1. All text lengths are UTF-8 bytes.
export function encodeCommandContext({ tabId, frameId, documentId, origin }, normalizeOrigin) {
    if (!Number.isInteger(tabId) || tabId < 0 || tabId > 2147483647 || frameId !== 0 ||
        typeof documentId !== "string" || !/^[a-z0-9-]{1,64}$/i.test(documentId) ||
        typeof origin !== "string" || normalizeOrigin(origin) !== origin) throw invalid();
    const document = textEncoder.encode(documentId);
    const address = textEncoder.encode(origin);
    if (address.length > 2048) throw invalid();
    const result = new Uint8Array(7 + document.length + address.length);
    const view = new DataView(result.buffer);
    view.setInt32(0, tabId);
    result[4] = document.length;
    result.set(document, 5);
    view.setUint16(5 + document.length, address.length);
    result.set(address, 7 + document.length);
    return result;
}

export function encodeGenerate(context, id, length, classMask, normalizeOrigin) {
    if (!(id instanceof Uint8Array) || id.length !== 16 || !Number.isInteger(length) || length < 12 || length > 128 ||
        !Number.isInteger(classMask) || (classMask & 0b1111) === 0 || (classMask & ~0b1111) !== 0) throw invalid();
    const ctx = encodeCommandContext(context, normalizeOrigin);
    try {
        const result = new Uint8Array(17 + ctx.length + 2);
        result[0] = 5;
        result.set(id, 1);
        result.set(ctx, 17);
        result[17 + ctx.length] = length;
        result[17 + ctx.length + 1] = classMask;
        return result;
    } finally { ctx.fill(0); }
}

export function decodeGenerateReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 ||
        payload.length < 20 || payload.length > maxCommandReply || payload[0] !== 133 || payload[17] !== 0 ||
        !payload.subarray(1, 17).every((byte, n) => id[n] === byte)) throw invalid();
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const size = view.getUint16(18);
    if (size < 12 || size > 128 || payload.length !== 20 + size) throw invalid();
    return textDecoder.decode(payload.subarray(20));
}

export function encodeSave(context, id, name, username, password, normalizeOrigin) {
    if (!(id instanceof Uint8Array) || id.length !== 16 || typeof name !== "string" || typeof username !== "string" ||
        !(password instanceof Uint8Array) || password.length === 0 || password.length > 16384) throw invalid();
    const nameBytes = textEncoder.encode(name);
    const userBytes = textEncoder.encode(username);
    if (nameBytes.length > 256 || userBytes.length > 1024 || /\p{Cc}/u.test(name) || /\p{Cc}/u.test(username)) throw invalid();
    const ctx = encodeCommandContext(context, normalizeOrigin);
    try {
        const result = new Uint8Array(17 + ctx.length + 6 + nameBytes.length + userBytes.length + password.length);
        const view = new DataView(result.buffer);
        let offset = 0;
        result[offset++] = 6;
        result.set(id, offset); offset += 16;
        result.set(ctx, offset); offset += ctx.length;
        view.setUint16(offset, nameBytes.length); offset += 2;
        result.set(nameBytes, offset); offset += nameBytes.length;
        view.setUint16(offset, userBytes.length); offset += 2;
        result.set(userBytes, offset); offset += userBytes.length;
        view.setUint16(offset, password.length); offset += 2;
        result.set(password, offset);
        return result;
    } finally {
        ctx.fill(0);
        nameBytes.fill(0);
        userBytes.fill(0);
    }
}

export function decodeSaveReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 ||
        payload.length !== 18 || payload[0] !== 134 || (payload[17] !== 0 && payload[17] !== 1) ||
        !payload.subarray(1, 17).every((byte, n) => id[n] === byte)) throw invalid();
    return payload[17] === 0 ? "SAVED" : "DUPLICATE_RESELECT";
}

export function encodeUpdate(context, id, handle, password, normalizeOrigin) {
    if (!(id instanceof Uint8Array) || id.length !== 16 || typeof handle !== "string" || !/^[0-9a-f]{32}$/.test(handle) ||
        !(password instanceof Uint8Array) || password.length === 0 || password.length > 16384) throw invalid();
    const ctx = encodeCommandContext(context, normalizeOrigin);
    try {
        const result = new Uint8Array(17 + ctx.length + 16 + 2 + password.length);
        const view = new DataView(result.buffer);
        let offset = 0;
        result[offset++] = 7;
        result.set(id, offset); offset += 16;
        result.set(ctx, offset); offset += ctx.length;
        for (let i = 0; i < 16; i++) result[offset + i] = parseInt(handle.slice(i * 2, i * 2 + 2), 16);
        offset += 16;
        view.setUint16(offset, password.length); offset += 2;
        result.set(password, offset);
        return result;
    } finally { ctx.fill(0); }
}

export function decodeUpdateReply(payload, id) {
    if (!(payload instanceof Uint8Array) || !(id instanceof Uint8Array) || id.length !== 16 ||
        payload.length !== 18 || payload[0] !== 135 || payload[17] > 2 ||
        !payload.subarray(1, 17).every((byte, n) => id[n] === byte)) throw invalid();
    return ["UPDATED", "STALE_RESELECT", "REJECTED"][payload[17]];
}

function invalid() { return new Error("Invalid browser command message"); }
