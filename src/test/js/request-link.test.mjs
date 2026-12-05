import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = new URL("../../main/resources/static/js/request-link.js", import.meta.url);
const source = readFileSync(script, "utf8");
const copied = "Request link copied.";
const manualCopy = "Copy the address from your browser to share the request.";
const requestUrl = "https://access.example.test/requests/example";
const location = new URL(requestUrl + "?page=2");

function loadCopyButton(writeText) {
    let click;
    const status = { textContent: "" };
    const elements = {
        "copy-request": {
            hidden: true,
            addEventListener(event, handler) {
                assert.equal(event, "click");
                click = handler;
            }
        },
        "copy-result": status
    };
    runInNewContext(source, {
        document: { getElementById: (id) => elements[id] },
        navigator: { clipboard: { writeText } },
        window: { location }
    }, { filename: script.pathname });
    return { click, status };
}

for (const [outcome, settleLatest, settleEarlier, expected] of [
    ["success", "resolve", "reject", copied],
    ["failure", "reject", "resolve", manualCopy]
]) {
    test(`an earlier copy cannot overwrite the latest ${outcome}`, async () => {
        const earlier = Promise.withResolvers();
        const latest = Promise.withResolvers();
        const pending = [earlier.promise, latest.promise];
        const { click, status } = loadCopyButton(() => pending.shift());
        const earlierClick = click();
        const latestClick = click();

        latest[settleLatest]();
        await latestClick;
        assert.equal(status.textContent, expected);

        earlier[settleEarlier]();
        await earlierClick;
        assert.equal(status.textContent, expected);
    });
}

test("a failed copy gives manual instructions and a retry can succeed", async () => {
    const first = Promise.withResolvers();
    const retry = Promise.withResolvers();
    const pending = [first.promise, retry.promise];
    const written = [];
    const { click, status } = loadCopyButton((url) => {
        written.push(url);
        return pending.shift();
    });

    const firstClick = click();
    first.reject(new Error("Clipboard unavailable"));
    await firstClick;
    assert.equal(status.textContent, manualCopy);

    const retryClick = click();
    retry.resolve();
    await retryClick;
    assert.equal(status.textContent, copied);
    assert.deepEqual(written, [requestUrl, requestUrl]);
});
