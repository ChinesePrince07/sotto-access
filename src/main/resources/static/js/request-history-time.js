const timeZoneControl = document.getElementById("request-time-zone");
const localTimeToggle = timeZoneControl.querySelector("input");

try {
    const format = new Intl.DateTimeFormat("en-GB", {
        day: "numeric",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
        timeZoneName: "shortOffset"
    });
    const displays = Array.from(document.querySelectorAll("main time[datetime]"), (element) => {
        // Instant can include more fractional digits than the browser Date format.
        const instant = new Date(element.dateTime.replace(/(\.\d{3})\d+Z$/, "$1Z"));
        return { element, utc: element.textContent, local: format.format(instant) };
    });

    const preferenceKey = "sotto.access.requestTimes.local";
    const renderTimes = () => {
        for (const { element, utc, local } of displays) {
            element.textContent = localTimeToggle.checked ? local : utc;
        }
    };
    const restorePreference = () => {
        try {
            localTimeToggle.checked = window.sessionStorage.getItem(preferenceKey) === "true";
        } catch {
            // Keep the current choice if the browser blocks storage.
        }
        renderTimes();
    };

    localTimeToggle.checked = false;
    restorePreference();
    localTimeToggle.addEventListener("change", () => {
        renderTimes();
        try {
            window.sessionStorage.setItem(preferenceKey, String(localTimeToggle.checked));
        } catch {
            // The reader can still switch times on the current page.
        }
    });
    window.addEventListener("pageshow", (event) => {
        if (event.persisted) restorePreference();
    });
    timeZoneControl.hidden = false;
} catch (error) {
    // Keep the UTC display if the browser cannot format an offset or a timestamp.
    if (!(error instanceof RangeError)) throw error;
}
