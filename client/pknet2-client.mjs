// Load the licensed js-API/pknet.js before using this module.
// PINs are passed only to the local vendor bridge, never to TrustService.
export class Pknet2Client {
    constructor(vendor = globalThis) { this.vendor = vendor; }

    call(target, method, ...args) {
        return new Promise((resolve, reject) => target[method](resolve,
            () => reject(new Error(`Pknet2: ${method} a échoué.`)), ...args));
    }

    async initialize({ propertiesUrl, licenseUrl }) {
        await this.call(this.vendor.com_intesi_pknet_PKNet, "init",
            propertiesUrl, null, licenseUrl, false, null);
        await this.call(this.vendor.com_intesi_pknet_PKNet, "setProperty", "ValidCredFilter", "1");
    }

    finalize() { return this.call(this.vendor.com_intesi_pknet_PKNet, "Finalize"); }

    // Signs the exact UTF-8 payload received from /api/auth/challenge.
    async signChallenge(challenge, pin) {
        const envelope = new this.vendor.com_intesi_pknet_Envelope();
        const response = await this.call(envelope, "sign",
            Array.from(new TextEncoder().encode(challenge.Payload ?? challenge.payload)), null, [pin]);
        const bytes = response?.result?.find(field => field.key === "value")?.value;
        if (!Array.isArray(bytes) || bytes.length === 0 || bytes.some(n => !Number.isInteger(n) || n < -128 || n > 255))
            throw new Error("Réponse Pknet2 incorrecte.");
        const binary = bytes.map(n => String.fromCharCode(n & 255)).join("");
        return { challengeId: challenge.Id ?? challenge.id, response: btoa(binary) };
    }

    // File URLs refer to files handled by the installed local Pknet2 bridge.
    async signPdf({ inputUrl, outputUrl, pin, reason = null, location = null, contact = null }) {
        this.checkFiles(inputUrl, outputUrl);
        const envelope = new this.vendor.com_intesi_pknet_Envelope();
        await this.call(envelope, "pdfsign", inputUrl, 0, null, null, reason, location, contact,
            null, [pin], null, null, 0, 1, 0, 0, outputUrl);
    }

    async signXml({ inputUrl, outputUrl, pin }) {
        this.checkFiles(inputUrl, outputUrl);
        const reference = new this.vendor.com_intesi_pknet_XMLReference();
        await this.call(this.vendor, "com_intesi_pknet_XMLReference_init",
            reference, null, false, null, null, "", null, false, false);
        const envelope = new this.vendor.com_intesi_pknet_XMLEnvelope();
        await this.call(envelope, "xmlsign", inputUrl, null, [reference], null, null, [pin], 1, null, outputUrl);
    }

    checkFiles(inputUrl, outputUrl) {
        if (typeof inputUrl !== "string" || typeof outputUrl !== "string" ||
            !inputUrl.startsWith("file:///") || !outputUrl.startsWith("file:///") || inputUrl === outputUrl)
            throw new Error("Deux fichiers locaux distincts sont requis.");
    }
}
