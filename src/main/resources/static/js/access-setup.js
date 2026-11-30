const fragment = new URLSearchParams(window.location.hash.slice(1));
history.replaceState(null, "", window.location.pathname);
const codes = fragment.getAll("code");
if (codes.length === 1 && codes[0]) {
    const form = document.getElementById("handoff");
    form.elements.code.value = codes[0];
    form.hidden = false;
    document.getElementById("setup-help").hidden = true;
    const retry = document.getElementById("resume");
    if (retry) retry.hidden = true;
}
