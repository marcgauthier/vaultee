"use strict";

const port = chrome.runtime.connect({ name: "save-confirm" });
const result = document.getElementById("result");
const decision = document.getElementById("decision");
let decided = false;
port.onMessage.addListener(message => {
    if (message.kind === "proposal" && !decided) {
        document.getElementById("origin").textContent = message.origin;
        document.getElementById("account").textContent = message.username;
        result.textContent = "Save this login in Vaultee? The password itself is never shown here. Desktop will review it before saving.";
    }
});
document.getElementById("save").addEventListener("click", () => {
    if (decided) return;
    decided = true;
    decision.replaceChildren();
    result.textContent = "Saving in Vaultee Desktop…";
    port.postMessage({ kind: "confirm", ok: true });
});
document.getElementById("cancel").addEventListener("click", () => {
    if (decided) return;
    decided = true;
    decision.replaceChildren();
    result.textContent = "Save canceled.";
    port.postMessage({ kind: "confirm", ok: false });
});
port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    decision.replaceChildren();
    if (!decided) result.textContent = "Request ended. Close this popup and try again from the website.";
});
