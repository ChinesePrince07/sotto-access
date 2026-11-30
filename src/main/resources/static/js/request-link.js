const copyButton = document.getElementById("copy-request");
copyButton.hidden = false;
copyButton.addEventListener("click", async () => {
    const status = document.getElementById("copy-result");
    try {
        await navigator.clipboard.writeText(window.location.origin + window.location.pathname);
        status.textContent = "Request link copied.";
    } catch {
        status.textContent = "Copy the address from your browser to share the request.";
    }
});
