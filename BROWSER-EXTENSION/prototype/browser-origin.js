// Shared by privileged context checks and the isolated one-shot form script.
(() => {
    function browserOrigin(value) {
        if (typeof value !== "string" || value.length > 2048 || !/^https:\/\//i.test(value) ||
            /[\x00-\x20\x7f\\\p{White_Space}\ufeff]/u.test(value)) return null;

        const authority = value.slice(8).split(/[/?#]/, 1)[0];
        const parts = /^(\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$/i.exec(authority);
        if (!parts) return null;
        const [, rawHost, portText] = parts;
        const port = portText === undefined ? 443 : Number(portText);
        if (port > 65535) return null;

        let url;
        try { url = new URL(value); }
        catch { return null; }
        if (url.protocol !== "https:" || url.username || url.password || Number(url.port || 443) !== port) return null;

        let host;
        if (rawHost.startsWith("[")) {
            host = expandIpv6(url.hostname);
            if (host === null) return null;
        } else {
            host = rawHost.toLowerCase();
            if (host.length > 253 || url.hostname !== host ||
                host.split(".").some(label => label.length === 0 || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) {
                return null;
            }
        }
        return "https://" + host + (port === 443 ? "" : ":" + port);
    }

    function expandIpv6(hostname) {
        if (!hostname.startsWith("[") || !hostname.endsWith("]")) return null;
        const [left, right] = hostname.slice(1, -1).split("::");
        const start = left ? left.split(":") : [];
        const end = right ? right.split(":") : [];
        const groups = right === undefined ? start : [...start, ...Array(8 - start.length - end.length).fill("0"), ...end];
        if (groups.length !== 8) return null;
        return "[" + groups.join(":") + "]";
    }

    globalThis.vaulteeBrowserOrigin = browserOrigin;
})();
