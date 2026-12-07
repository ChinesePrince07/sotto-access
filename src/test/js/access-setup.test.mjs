import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = new URL("../../main/resources/static/js/access-setup.js", import.meta.url);
const source = readFileSync(script, "utf8");
const setupUrl = "https://access.example.test/access/setup";

function openSetup(fragment, { previousSetup = true } = {}) {
    const location = new URL(setupUrl + fragment);
    const handoff = {
        hidden: true,
        elements: { code: { value: "" } },
        submit() {
            assert.fail("Setup requires the owner to submit the form");
        },
        requestSubmit() {
            assert.fail("Setup requires the owner to submit the form");
        }
    };
    const help = { hidden: false };
    const resume = previousSetup ? { hidden: false } : null;
    const elements = { handoff, "setup-help": help, resume };
    runInNewContext(source, {
        URLSearchParams,
        window: { location },
        document: { getElementById: (id) => elements[id] },
        history: {
            replaceState(_state, _title, url) {
                assert.equal(handoff.hidden, true);
                assert.equal(handoff.elements.code.value, "");
                location.href = new URL(url, location).href;
            }
        }
    }, { filename: script.pathname });
    return { location, handoff, help, resume };
}

test("clears the setup fragment before showing the confirmation form", () => {
    const { location, handoff, help, resume } = openSetup("#code=fixture%2Bcode");

    assert.equal(location.href, setupUrl);
    assert.equal(handoff.elements.code.value, "fixture+code");
    assert.equal(handoff.hidden, false);
    assert.equal(help.hidden, true);
    assert.equal(resume.hidden, true);
});

test("shows the confirmation form when there is no previous setup", () => {
    const { location, handoff } = openSetup("#code=fixture-code", { previousSetup: false });

    assert.equal(location.href, setupUrl);
    assert.equal(handoff.elements.code.value, "fixture-code");
    assert.equal(handoff.hidden, false);
});

for (const [label, fragment] of [
    ["no code", ""],
    ["an empty code", "#code="],
    ["multiple codes", "#code=first&code=second"]
]) {
    test(`keeps previous setup available when the link has ${label}`, () => {
        const { location, handoff, help, resume } = openSetup(fragment);

        assert.equal(location.href, setupUrl);
        assert.equal(handoff.elements.code.value, "");
        assert.equal(handoff.hidden, true);
        assert.equal(help.hidden, false);
        assert.equal(resume.hidden, false);
    });
}
