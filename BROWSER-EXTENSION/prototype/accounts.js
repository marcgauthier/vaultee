"use strict";

const port = chrome.runtime.connect({ name: "login-selection" });
const result = document.getElementById("result");
const accounts = document.getElementById("accounts");
let selected = false;
let finished = false;
port.onMessage.addListener(message => {
    if (message.kind === "choices" && !selected) {
        document.getElementById("origin").textContent = message.origin;
        accounts.replaceChildren();
        for (const choice of message.choices) {
            const button = document.createElement("button");
            button.type = "button";
            button.textContent = `${choice.name} (${choice.username})`;
            button.addEventListener("click", () => {
                if (selected) return;
                selected = true;
                for (const account of accounts.children) account.disabled = true;
                result.textContent = "Checking selection in Vaultee…";
                port.postMessage({ kind: "select", handle: choice.handle });
            });
            accounts.append(button);
        }
        result.textContent = "Select one account. Closing before choosing cancels; after choosing, approve in Vaultee Desktop, then return here and click Vaultee again to complete.";
    } else if (message.kind === "result") {
        finished = true;
        accounts.replaceChildren();
        result.textContent = message.result === "SECURITY_REVIEW_REQUIRED"
            ? "Selection checked. Credential release is disabled pending independent security review. Return to the website and click Vaultee to complete this check."
            : "No matching accounts.";
    }
});
port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    accounts.replaceChildren();
    if (!finished) result.textContent = selected
        ? "Choice sent. Approve in Vaultee Desktop, then return to the website and click Vaultee to complete."
        : "Request ended. Close this popup and try again from the website.";
});
