# Google Consent Mode v2 `gcd` & `gcs` Parameter Decoder + DSGVO / GDPR Pre-Consent Audit Reference (2026–2027)

[![Live Decoder & Edge Scanner](https://img.shields.io/badge/Live_Decoder-launchfastinco.com%2Fconsentradar-4f46e5)](https://launchfastinco.com/consentradar/)
[![DSGVO Prüfer (DE)](https://img.shields.io/badge/DE-Google_Consent_Mode_v2_Pr%C3%BCfer-0ea5e9)](https://launchfastinco.com/consentradar/google-consent-mode-v2-pruefer)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)](./LICENSE)

Open-source, zero-dependency JavaScript library and JSON lookup dictionary for decoding **Google Consent Mode v2** network parameters (`gcd` and `gcs` on GA4, Google Ads, DoubleClick, and Server-Side GTM `/g/collect` pings), classifying **30+ marketing/analytics cookies**, detecting **22+ EU Consent Management Platforms (CMPs)**, and spotting **DSGVO / GDPR pre-consent leaks** (such as remote Google Fonts IP transmission).

---

## 1. How Google Consent Mode v2 Encodes `gcd` (`13p3p3p3p5` vs. `13r3r3r3r5`)

Every GA4 and Google Ads hit includes a `gcd=` query parameter (for example, `gcd=13p3p3p3p5` before banner interaction, or `gcd=13r3r3r3r5` after clicking *Accept All*).

After the 2-digit version prefix (`11` or `13`), **four consecutive `<letter><digit>` pairs** encode the exact lifecycle (`default` → `update`) of the 4 mandatory **Google Consent Mode v2** signals in fixed order:

1. `ad_storage`
2. `analytics_storage`
3. `ad_user_data` *(mandatory in Consent Mode v2)*
4. `ad_personalization` *(mandatory in Consent Mode v2)*

### Complete `gcd` Letter Lookup Table

| `gcd` Letter | `default` State | `update` State | Effective State | Real-World Audit Meaning |
| :---: | :---: | :---: | :---: | :--- |
| **`l`** | `unset` | `unset` | `unset` | Signal **never configured** (if seen on positions 3 & 4, site is stuck on **Legacy Consent Mode v1**). |
| **`p`** | `denied` | `unset` | `denied` | **Compliant pre-consent baseline** (`default: 'denied'`, visitor has not clicked the banner yet). |
| **`q`** | `denied` | `denied` | `denied` | Default `denied` + visitor clicked **Reject All** (`update: 'denied'`). |
| **`r`** | `denied` | `granted` | `granted` | Default `denied` + visitor clicked **Accept All** (`update: 'granted'`). |
| **`t`** | `granted` | `unset` | `granted` | **Critical GDPR/DSGVO Violation in EEA:** Default hardcoded to `granted` before consent! |
| **`u`** | `granted` | `denied` | `denied` | Default `granted`, subsequently updated to `denied`. |
| **`v`** | `granted` | `granted` | `granted` | Both `default` and `update` set to `granted`. |
| **`m`** | `unset` | `denied` | `denied` | Missing `default` command; `update` set to `denied`. |
| **`n`** | `unset` | `granted` | `granted` | Missing `default` command; `update` set to `granted`. |

### `gcs` 4-Character Parameter Quick Reference

| `gcs` Value | `ad_storage` | `analytics_storage` | Meaning |
| :---: | :---: | :---: | :--- |
| **`G100`** | `denied` | `denied` | Pre-consent / Rejected all cookies (Advanced Consent Mode cookieless ping) |
| **`G101`** | `denied` | `granted` | Analytics accepted, Marketing/Ads rejected |
| **`G110`** | `granted` | `denied` | Marketing/Ads accepted, Analytics rejected |
| **`G111`** | `granted` | `granted` | Full consent granted |
| **`G1--`** | `unset` | `unset` | Consent Mode not configured |

> **Test Any Domain or Decode `gcd`/`gcs` Strings Instantly in Your Browser:**  
> 👉 **[ConsentRadar Live Web Scanner & `gcd`/`gcs` Decoder](https://launchfastinco.com/consentradar/)**

---

## 2. Quick Usage (Node.js & Browser)

```js
const {
  decodeGcdParam,
  decodeGcsParam,
  extractGoogleBeacons,
  evaluateConsentAudit
} = require("./decode-consent-mode-v2");

console.log(decodeGcsParam("G100"));
// { raw: 'G100', ad_storage: 'denied', analytics_storage: 'denied' }

console.log(decodeGcdParam("13p3p3l3l5"));
/*
{
  raw: '13p3p3l3l5',
  signals: {
    ad_storage: { def: 'denied', upd: 'unset', effective: 'denied', label: 'default_denied' },
    analytics_storage: { def: 'denied', upd: 'unset', effective: 'denied', label: 'default_denied' },
    ad_user_data: { def: 'unset', upd: 'unset', effective: 'unset', label: 'not_set' },
    ad_personalization: { def: 'unset', upd: 'unset', effective: 'unset', label: 'not_set' }
  }
}
// -> Immediately reveals Legacy Consent Mode v1 (missing v2 ad_user_data & ad_personalization)!
*/
```

---

## 3. Deutsch: DSGVO, TDDDG § 25 & Google Consent Mode v2 Kurzleitfaden

Für Agenturen, Datenschutzbeauftragte und Shop-Betreiber im DACH-Raum prüft die Engine zusätzlich typische **Vor-Einwilligungs-Verstöße (Pre-Consent Leaks)**:

- **Externe Google Fonts (`fonts.googleapis.com` / `fonts.gstatic.com`):** Überträgt die Besucher-IP ohne Einwilligung an Google-Server (*LG München I, Az. 3 O 17493/20* — Abmahnrisiko; Lösung: lokale `.woff2` Einbindung).
- **Marketing- & Tracking-Cookies vor Konsens:** Erkennt `_fbp` (Meta), `_ttp` (TikTok), `_gcl_au` (Google Ads), `_uetsid` (Bing Ads), `_ga` (GA4), `_clck` (Clarity) und `_hjSession` (Hotjar), falls `ad_storage` bzw. `analytics_storage` noch auf `denied` stehen.
- **IAB TCF v2.2+ Validierung:** Prüft `tcfPolicyVersion >= 4` sowie `gdprApplies` über `__tcfapi` (Usercentrics, Cookiebot, Borlabs Cookie, Real Cookie Banner, Consentmanager.net, Iubenda, OneTrust, Axeptio, Didomi).

---

## 4. Multilingual Technical Guides & Live Browser Checkers

- 🇩🇪 **[Google Consent Mode v2 Prüfer (kostenlos online testen)](https://launchfastinco.com/consentradar/google-consent-mode-v2-pruefer)**
- 🇩🇪 **[DSGVO Cookie- & Google-Fonts-Scanner](https://launchfastinco.com/consentradar/dsgvo-cookie-und-google-fonts-scanner)**
- 🇮🇹 **[Verifica Google Consent Mode v2, Iubenda & Cookie GDPR](https://launchfastinco.com/consentradar/verifica-google-consent-mode-v2-gdpr)**
- 🇬🇧 **[Google Consent Mode v2 Checker & `gcd`/`gcs` Inspector](https://launchfastinco.com/consentradar/google-consent-mode-v2-checker)**
- 📄 **[Machine-Readable JSON Reference (`consent-mode-v2-reference.json`)](./consent-mode-v2-reference.json)**

## License

Released under the [MIT License](./LICENSE) by LaunchFast Technologies. Independent compliance auditing utility; not affiliated with or endorsed by Google LLC or IAB Europe.
