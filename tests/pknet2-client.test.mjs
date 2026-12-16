import { test } from "node:test";
import assert from "node:assert/strict";
import { Pknet2Client } from "../client/pknet2-client.mjs";

test("challenge signs exact UTF-8 bytes; response contains no PIN", async () => {
    let captured;
    const vendor = { com_intesi_pknet_Envelope: class {
        sign(ok, fail, ...args) { captured = args; ok({ result: [{ key: "value", value: [-1, 1, 2] }] }); }
    } };
    const proof = await new Pknet2Client(vendor).signChallenge({ id: "id", payload: "éA==" }, "secret");
    assert.deepEqual(captured[0], Array.from(new TextEncoder().encode("éA==")));
    assert.deepEqual(captured[2], ["secret"]);
    assert.deepEqual(proof, { challengeId: "id", response: "/wEC" });
    assert.ok(!JSON.stringify(proof).includes("secret"));
});
test("PDF and XML use vendor signatures and distinct output files", async () => {
    let pdf, xml, reference;
    const vendor = {
        com_intesi_pknet_Envelope: class { pdfsign(ok, fail, ...args) { pdf = args; ok(); } },
        com_intesi_pknet_XMLReference: class {},
        com_intesi_pknet_XMLReference_init(ok, fail, ...args) { reference = args; ok(); },
        com_intesi_pknet_XMLEnvelope: class { xmlsign(ok, fail, ...args) { xml = args; ok(); } }
    };
    const client = new Pknet2Client(vendor);
    const input = { inputUrl: "file:///C:/source", outputUrl: "file:///C:/signed", pin: "pin" };
    await client.signPdf(input);
    assert.equal(pdf.length, 16);
    assert.deepEqual(pdf[8], ["pin"]);
    assert.equal(pdf[15], input.outputUrl);
    await client.signXml(input);
    assert.equal(reference[5], ""); // Reference covers whole document.
    assert.equal(xml[6], 1); // Enveloped mode.
    assert.equal(xml[8], input.outputUrl);
    await assert.rejects(client.signPdf({ ...input, outputUrl: input.inputUrl }));
    await assert.rejects(client.signXml({ ...input, inputUrl: "https://example.com/a.xml" }));
});
