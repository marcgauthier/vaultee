"use strict";

const field = id => document.getElementById(id);
const port = chrome.runtime.connect({ name: "synthetic-status" });
let paired = false;
port.onMessage.addListener(message => {
    if (message.kind === "identity") {
        field("extension").value = chrome.runtime.id;
        field("profile").value = message.profile;
        field("public").value = message.point;
        paired = message.paired;
        field("manual-pin").hidden = paired;
        field("pin").required = !paired;
        field("pair-form").hidden = paired;
        field("reset").hidden = !paired;
        field("status").disabled = false;
        field("result").textContent = "Ready for status listener.";
    } else if (message.kind === "confirm") {
        field("fingerprint").textContent = message.fingerprint;
        field("confirm").hidden = false;
    } else if (message.kind === "reset") {
        location.reload();
    } else if (message.kind === "result") {
        field("confirm").hidden = true;
        field("result").textContent = message.ok
            ? (message.pairedNow ? "Browser pairing committed." : "Authenticated synthetic status received.")
            : "Synthetic status exchange failed.";
    }
});
port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    field("status").disabled = true;
    field("pair-form").hidden = true;
    field("reset").hidden = true;
    field("confirm").hidden = true;
    if (field("result").textContent !== "Authenticated synthetic status received.") {
        field("result").textContent = "Status lab disconnected. Reload to try again.";
    }
});
field("status-form").addEventListener("submit", event => {
    event.preventDefault();
    field("status").disabled = true;
    field("result").textContent = "Checking synthetic status…";
    port.postMessage(paired ? { kind: "status" } : { kind: "status", pin: field("pin").value });
    field("pin").value = "";
});

field("pair-form").addEventListener("submit", event => {
    event.preventDefault();
    field("pair-form").hidden = true;
    field("status").disabled = true;
    port.postMessage({ kind: "pair", code: field("code").value });
    field("code").value = "";
    field("result").textContent = "Verifying desktop…";
});

for (const [id, ok] of [["approve", true], ["decline", false]]) {
    field(id).addEventListener("click", () => {
        field("confirm").hidden = true;
        port.postMessage({ kind: "approve", ok });
    });
}
field("reset").addEventListener("click", () => {
    if (confirm("Forget this desktop pairing? You may also need to revoke the browser in Vaultee."))
        port.postMessage({ kind: "reset" });
});
