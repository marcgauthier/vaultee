const databaseName = "vaultee-browser-pairing";
const storeName = "identity";
const recordKey = "desktop";

// This module belongs to the extension's privileged background context.
// Do not expose the returned identity through runtime messages.
export async function createPendingIdentity() {
    const algorithm = { name: "ECDSA", namedCurve: "P-256" };
    const identity = await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]);
    return {
        privateKey: identity.privateKey,
        publicPoint: new Uint8Array(await crypto.subtle.exportKey("raw", identity.publicKey)),
        profileId: crypto.getRandomValues(new Uint8Array(16))
    };
}

export async function commitDesktopPin(identity, desktopPoint, signal) {
    const { privateKey, publicPoint, profileId } = identity;
    const pairing = { v: 1, privateKey, publicPoint, profileId, desktopPoint };
    await validate(pairing);
    // add() refuses to replace a previously pinned desktop, even across workers.
    await transact("readwrite", store => store.add(pairing, recordKey), signal);
}

export async function readDesktopPin() {
    const pairing = await transact("readonly", store => store.get(recordKey));
    if (pairing === undefined) return null;
    await validate(pairing);
    return pairing;
}

export async function clearDesktopPin() {
    await transact("readwrite", store => store.delete(recordKey));
}

async function validate(pairing) {
    if (pairing?.v !== 1 || Object.keys(pairing).length !== 5 ||
        !(pairing.profileId instanceof Uint8Array) || pairing.profileId.length !== 16 ||
        !(pairing.privateKey instanceof CryptoKey) || pairing.privateKey.extractable || pairing.privateKey.type !== "private" ||
        pairing.privateKey.algorithm.name !== "ECDSA" || pairing.privateKey.algorithm.namedCurve !== "P-256" ||
        pairing.privateKey.usages.length !== 1 || pairing.privateKey.usages[0] !== "sign") {
        throw new Error("Invalid browser pairing identity");
    }

    const curve = { name: "ECDSA", namedCurve: "P-256" };
    for (const point of [pairing.publicPoint, pairing.desktopPoint]) {
        if (!(point instanceof Uint8Array) || point.length !== 65 || point[0] !== 4)
            throw new Error("Invalid browser pairing point");
    }
    const publicKey = await crypto.subtle.importKey("raw", pairing.publicPoint, curve, false, ["verify"]);
    await crypto.subtle.importKey("raw", pairing.desktopPoint, curve, false, ["verify"]);
    const proofAlgorithm = { name: "ECDSA", hash: "SHA-256" };
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const proof = await crypto.subtle.sign(proofAlgorithm, pairing.privateKey, challenge);
    if (!await crypto.subtle.verify(proofAlgorithm, publicKey, proof, challenge))
        throw new Error("Browser pairing key does not match its public point");
}

async function transact(mode, issue, signal) {
    signal?.throwIfAborted();
    const db = await new Promise((resolve, reject) => {
        const open = indexedDB.open(databaseName, 1);
        let blocked = false;
        open.onupgradeneeded = () => open.result.createObjectStore(storeName);
        open.onerror = () => reject(new Error("Browser pairing storage unavailable"));
        open.onblocked = () => {
            blocked = true;
            reject(new Error("Browser pairing storage blocked"));
        };
        open.onsuccess = () => {
            if (blocked) open.result.close();
            else resolve(open.result);
        };
    });

    try {
        signal?.throwIfAborted();
        return await new Promise((resolve, reject) => {
            const transaction = db.transaction(storeName, mode, { durability: "strict" });
            if (mode === "readwrite" && transaction.durability !== "strict") {
                transaction.abort();
                reject(new Error("Browser pairing storage lacks strict durability"));
                return;
            }
            const request = issue(transaction.objectStore(storeName));
            const cancel = () => {
                try { transaction.abort(); }
                catch (error) {
                    if (error.name !== "InvalidStateError") throw error;
                }
            };
            signal?.addEventListener("abort", cancel, { once: true });
            transaction.onabort = () => {
                signal?.removeEventListener("abort", cancel);
                reject(new Error("Browser pairing storage transaction aborted"));
            };
            // A request's success event can precede a failed transaction commit.
            transaction.oncomplete = () => {
                signal?.removeEventListener("abort", cancel);
                resolve(request.result);
            };
        });
    } finally {
        db.close();
    }
}
