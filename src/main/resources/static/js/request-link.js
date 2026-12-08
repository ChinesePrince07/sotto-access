const requestButton = document.getElementById("copy-request");
const copyButton = requestButton ?? document.getElementById("copy-environment");
const copiedMessage = requestButton ? "Request link copied." : "Environment link copied.";
const manualCopyMessage = requestButton
    ? "Copy the address of the direct request link above to share the request."
    : "Open the published environment link and copy its address from your browser.";
let latestCopyAttempt = 0;
copyButton.hidden = false;
copyButton.addEventListener("click", async () => {
    const attempt = ++latestCopyAttempt;
    const status = document.getElementById("copy-result");
    status.textContent = "";
    let message = copiedMessage;
    try {
        const url = requestButton
            ? document.getElementById("direct-request-link").href
            : window.location.origin + copyButton.dataset.copyPath;
        await navigator.clipboard.writeText(url);
    } catch {
        message = manualCopyMessage;
    }
    if (attempt === latestCopyAttempt) {
        status.textContent = message;
    }
});
