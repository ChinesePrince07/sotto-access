import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = new URL("../../main/resources/static/js/request-history-time.js", import.meta.url);
const source = readFileSync(script, "utf8");

test("local time can cross midnight and switch back without changing the saved instants or order", () => {
    const submitted = "2026-12-09T00:15:00.123456Z";
    const approved = "2026-12-09T00:45:00Z";
    const utc = ["9 Dec 2026, 00:15 UTC", "9 Dec 2026, 00:15 UTC", "9 Dec 2026, 00:45 UTC"];
    const instants = [submitted, submitted, approved];
    const times = instants.map((dateTime, index) => ({ dateTime, textContent: utc[index] }));
    let change;
    const toggle = {
        checked: true,
        addEventListener(event, handler) {
            assert.equal(event, "change");
            change = handler;
        }
    };
    const control = {
        hidden: true,
        querySelector(selector) {
            assert.equal(selector, "input");
            return toggle;
        }
    };
    runInNewContext(source, {
        document: {
            getElementById(id) {
                assert.equal(id, "request-time-zone");
                return control;
            },
            querySelectorAll(selector) {
                assert.equal(selector, "main time[datetime]");
                return times;
            }
        },
        Intl: {
            DateTimeFormat: function (locale, options) {
                assert.equal(options.timeZone, undefined);
                return new Intl.DateTimeFormat(locale, { ...options, timeZone: "America/Los_Angeles" });
            }
        }
    }, { filename: script.pathname });

    assert.equal(control.hidden, false);
    assert.equal(toggle.checked, false);
    assert.deepEqual(times.map((time) => time.textContent), utc);

    toggle.checked = true;
    change();
    assert.deepEqual(times.map((time) => time.textContent),
        ["8 Dec 2026, 16:15 GMT-8", "8 Dec 2026, 16:15 GMT-8", "8 Dec 2026, 16:45 GMT-8"]);
    assert.deepEqual(times.map((time) => time.dateTime), instants);

    toggle.checked = false;
    change();
    assert.deepEqual(times.map((time) => time.textContent), utc);
    assert.deepEqual(times.map((time) => time.dateTime), instants);
});
