"use strict";

const assert = require("assert");
const ref = require("./consent-mode-v2-reference.json");
const {
  decodeGcsParam,
  decodeGcdParam,
  extractGoogleBeacons,
  classifyCookieName,
  detectCmpPlatforms,
  evaluateConsentAudit,
  DEMO_PROBE
} = require("./decode-consent-mode-v2");

const gcs = decodeGcsParam("G100");
assert.strictEqual(gcs.ad_storage, "denied");
assert.strictEqual(gcs.analytics_storage, "denied");

const gcdPre = decodeGcdParam("13p3p3p3p5");
assert.strictEqual(gcdPre.signals.ad_storage.effective, "denied");
assert.strictEqual(gcdPre.signals.ad_user_data.effective, "denied");
assert.strictEqual(gcdPre.signals.ad_personalization.effective, "denied");

const gcdPost = decodeGcdParam("13r3r3r3r5");
assert.strictEqual(gcdPost.signals.ad_storage.effective, "granted");
assert.strictEqual(gcdPost.signals.ad_personalization.effective, "granted");

const gcdV1 = decodeGcdParam("13p3p3l3l5");
assert.strictEqual(gcdV1.signals.ad_user_data.effective, "unset");

const beacons = extractGoogleBeacons([
  "https://region1.google-analytics.com/g/collect?v=2&tid=G-TEST123&gcs=G111&gcd=13r3r3r3r5&en=page_view"
]);
assert.strictEqual(beacons.length, 1);
assert.strictEqual(beacons[0].gcs.ad_storage, "granted");

assert.strictEqual(classifyCookieName("_fbp").category, "marketing");
assert.strictEqual(classifyCookieName("_ga").category, "analytics");
assert.strictEqual(classifyCookieName("CookieConsent").category, "cmp_necessary");

const cmps = detectCmpPlatforms({ scriptSrcs: ["https://app.usercentrics.eu/browser-ui/latest/loader.js"] });
assert(cmps.includes("Usercentrics"));

const demoAudit = evaluateConsentAudit(DEMO_PROBE);
assert.strictEqual(demoAudit.ok, true);
assert.strictEqual(demoAudit.gcmModeCode, "LEGACY_V1_ONLY");
assert.strictEqual(Object.keys(ref.gcdLetterMap).length, 9);

console.log("[PASS] All Google Consent Mode v2 gcd/gcs decoder & DSGVO audit assertions passed!");
