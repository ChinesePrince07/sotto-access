const copyButton = document.getElementById("copy-request");
let latestCopyAttempt = 0;
copyButton.hidden = false;
copyButton.addEventListener("click", async () => {
    const attempt = ++latestCopyAttempt;
    const status = document.getElementById("copy-result");
    let message = "Request link copied.";
    try {
        await navigator.clipboard.writeText(window.location.origin + window.location.pathname);
    } catch {
        message = "Copy the address from your browser to share the request.";
    }
    if (attempt === latestCopyAttempt) {
        status.textContent = message;
    }
});
