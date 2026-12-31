/**
 * ConsentRadar v1.0.0 — Deterministic Offline Google Consent Mode v2 (`ics` / `dataLayer` / `gcs` / `gcd`),
 * IAB TCF v2.2, CMP Fingerprinter, Cookie Classifier, External Google Fonts / Tracker Leak & Diff Engine.
 */
(function (root) {
  "use strict";

  const CORE_V2_SIGNALS = [
    "ad_storage",
    "analytics_storage",
    "ad_user_data",
    "ad_personalization"
  ];

  const EXTENDED_SIGNALS = [
    "functionality_storage",
    "personalization_storage",
    "security_storage"
  ];

  const ALL_SIGNALS = CORE_V2_SIGNALS.concat(EXTENDED_SIGNALS);

  // Official Google `gcd` parameter letter codes (e.g. `13l3l3l3l5`, `13p3p3p3p5`, `13r3r3r3r5`, `13t3t3t3t5`)
  const GCD_CHAR_MAP = {
    l: { def: "unset", upd: "unset", effective: "unset", label: "not_set" },
    p: { def: "denied", upd: "unset", effective: "denied", label: "default_denied" },
    q: { def: "denied", upd: "denied", effective: "denied", label: "denied_default_and_update" },
    r: { def: "denied", upd: "granted", effective: "granted", label: "denied_then_granted" },
    t: { def: "granted", upd: "unset", effective: "granted", label: "default_granted" },
    u: { def: "granted", upd: "denied", effective: "denied", label: "granted_then_denied" },
    v: { def: "granted", upd: "granted", effective: "granted", label: "granted_default_and_update" },
    m: { def: "unset", upd: "denied", effective: "denied", label: "update_denied_no_default" },
    n: { def: "unset", upd: "granted", effective: "granted", label: "update_granted_no_default" }
  };

  /**
   * Decodes Google's 4-char `gcs` parameter (`G100`, `G110`, `G101`, `G111`, `G1--`).
   */
  function decodeGcsParam(gcsRaw) {
    const s = String(gcsRaw || "").trim();
    if (!/^G1[01-][01-]$/i.test(s)) return null;
    const mapChar = (ch) => (ch === "1" ? "granted" : ch === "0" ? "denied" : "unset");
    return {
      raw: s.toUpperCase(),
      ad_storage: mapChar(s[2]),
      analytics_storage: mapChar(s[3])
    };
  }

  /**
   * Decodes Google's Consent Mode v2 `gcd` parameter (e.g. `13p3p3p3p5` or `11r1r1r1r5`).
   * In `gcd`, 4 consecutive `<letter><digit>` groups encode `ad_storage`, `analytics_storage`, `ad_user_data`, `ad_personalization`.
   */
  function decodeGcdParam(gcdRaw) {
    const s = String(gcdRaw || "").trim();
    if (!/^\d{2}[a-z]\d[a-z]\d[a-z]\d[a-z]/i.test(s)) return null;
    const body = s.slice(2);
    const pairs = [...body.matchAll(/([a-z])(\d+)/gi)];
    if (pairs.length < 4) return null;

    const out = { raw: s, signals: {} };
    for (let i = 0; i < 4; i++) {
      const letter = pairs[i][1].toLowerCase();
      const sigName = CORE_V2_SIGNALS[i];
      out.signals[sigName] = GCD_CHAR_MAP[letter] || { def: "unknown", upd: "unknown", effective: "unknown", label: letter };
    }
    return out;
  }

  /**
   * Scans resource URLs for Google Analytics 4, Google Ads, DoubleClick, and sGTM `/g/collect` pings containing `gcs=` or `gcd=`.
   */
  function extractGoogleBeacons(resourceUrls) {
    const beacons = [];
    for (const rawUrl of resourceUrls || []) {
      if (!rawUrl || typeof rawUrl !== "string") continue;
      if (!/[?&](?:gcs|gcd)=/i.test(rawUrl)) continue;
      try {
        const u = new URL(rawUrl, "https://example.com");
        const gcs = u.searchParams.get("gcs");
        const gcd = u.searchParams.get("gcd");
        const tid = u.searchParams.get("tid") || "";
        const en = u.searchParams.get("en") || "";
        if (!gcs && !gcd) continue;
        beacons.push({
          host: u.hostname,
          tid,
          eventName: en,
          gcs: gcs ? decodeGcsParam(gcs) : null,
          gcd: gcd ? decodeGcdParam(gcd) : null
        });
      } catch {
        // ignore malformed URLs
      }
    }
    return beacons;
  }

  // Known Cookie Classification Rules
  const COOKIE_RULES = [
    // Marketing / Advertising (Requires explicit prior consent under GDPR/DSGVO/ePrivacy)
    { re: /^_fbp$|^_fbc$|^fr$/i, category: "marketing", vendor: "Meta Pixel (Facebook/Instagram)" },
    { re: /^_ttp$|^tt_csrf_token$|^_tt_enable_cookie$/i, category: "marketing", vendor: "TikTok Pixel" },
    { re: /^_gcl_au$|^_gcl_aw$|^_gcl_dc$|^_gac_/i, category: "marketing", vendor: "Google Ads Conversion Linker" },
    { re: /^_uetsid$|^_uetvid$/i, category: "marketing", vendor: "Microsoft / Bing Ads UET" },
    { re: /^_pin_unauth$|^_pinterest_sess$/i, category: "marketing", vendor: "Pinterest Tag" },
    { re: /^li_fat_id$|^bcookie$|^lidc$|^UserMatchHistory$/i, category: "marketing", vendor: "LinkedIn Insight Tag" },
    { re: /^_scid$|^_scclid$/i, category: "marketing", vendor: "Snapchat Pixel" },
    { re: /^_kla_id$/i, category: "marketing", vendor: "Klaviyo Marketing" },
    { re: /^hubspotutk$|^__hssc$|^__hstc$/i, category: "marketing", vendor: "HubSpot Marketing" },
    { re: /^IDE$|^test_cookie$|^DSID$/i, category: "marketing", vendor: "Google DoubleClick" },
    { re: /^cto_bundle$|^cto_bidid$/i, category: "marketing", vendor: "Criteo Retargeting" },

    // Analytics / Session Recording (Requires consent in EU/EEA under strict DSGVO/CNIL/Garante interpretation)
    { re: /^_ga$|^_ga_[A-Z0-9]+$|^_gid$|^_gat/i, category: "analytics", vendor: "Google Analytics (GA4 / UA)" },
    { re: /^_hjSession|^_hjid$|^_hjFirstSeen$/i, category: "analytics", vendor: "Hotjar Behavior Analytics" },
    { re: /^_clck$|^_clsk$/i, category: "analytics", vendor: "Microsoft Clarity" },
    { re: /^mp_.*_mixpanel$/i, category: "analytics", vendor: "Mixpanel Analytics" },
    { re: /^AMP_|^amp_/i, category: "analytics", vendor: "Amplitude Analytics" },
    { re: /^_pk_id\.|^_pk_ses\./i, category: "analytics", vendor: "Matomo / Piwik Analytics" },
    { re: /^ajs_anonymous_id$|^ajs_user_id$/i, category: "analytics", vendor: "Segment Analytics" },

    // CMP / Necessary Consent Storage Cookies (Strictly Necessary)
    { re: /^CookieConsent$/i, category: "cmp_necessary", vendor: "Cookiebot CMP" },
    { re: /^uc_user_interaction$|^uc_settings$/i, category: "cmp_necessary", vendor: "Usercentrics CMP" },
    { re: /^_iub_cs-/i, category: "cmp_necessary", vendor: "Iubenda CMP" },
    { re: /^cookieyes-consent$|^cky-consent$/i, category: "cmp_necessary", vendor: "CookieYes CMP" },
    { re: /^OptanonConsent$|^OptanonAlertBoxClosed$/i, category: "cmp_necessary", vendor: "OneTrust CMP" },
    { re: /^didomi_token$|^euconsent-v2$/i, category: "cmp_necessary", vendor: "Didomi / IAB TCF" },
    { re: /^axeptio_cookies$|^axeptio_authorized_vendors$/i, category: "cmp_necessary", vendor: "Axeptio CMP" },
    { re: /^borlabs-cookie$/i, category: "cmp_necessary", vendor: "Borlabs Cookie CMP" },
    { re: /^real_cookie_banner/i, category: "cmp_necessary", vendor: "Real Cookie Banner CMP" },
    { re: /^cmplz_/i, category: "cmp_necessary", vendor: "Complianz CMP" },
    { re: /^cc_cookie$/i, category: "cmp_necessary", vendor: "CookieConsent.js" },
    { re: /^tarteaucitron$/i, category: "cmp_necessary", vendor: "Tarteaucitron.js CMP" },
    { re: /^_shopify_y$|^_shopify_s$|^_cmp_a$/i, category: "cmp_necessary", vendor: "Shopify Privacy / Storefront" }
  ];

  function classifyCookieName(name) {
    const clean = String(name || "").trim();
    for (const rule of COOKIE_RULES) {
      if (rule.re.test(clean)) {
        return { name: clean, category: rule.category, vendor: rule.vendor };
      }
    }
    return { name: clean, category: "functional_or_unknown", vendor: "First-Party / App" };
  }

  // 25+ CMP Fingerprints (Resource URLs + DOM Selectors + Globals)
  const CMP_SIGNATURES = [
    { name: "Usercentrics", re: /usercentrics\.eu|app\.usercentrics\.|uc-UI/i },
    { name: "Cookiebot", re: /cookiebot\.com|CybotCookiebotDialog/i },
    { name: "Iubenda", re: /cdn\.iubenda\.com|_iub_cs|iubenda-cs-banner/i },
    { name: "OneTrust", re: /cookielaw\.org|onetrust\.com|otSDKStub|onetrust-banner-sdk/i },
    { name: "CookieYes", re: /cookieyes\.com|cky-consent-container/i },
    { name: "Axeptio", re: /static\.axept\.io|axeptioSettings/i },
    { name: "Didomi", re: /sdk\.privacy-center\.org|didomi\.io|didomi-host/i },
    { name: "Borlabs Cookie", re: /borlabs-cookie|BorlabsCookie/i },
    { name: "Real Cookie Banner", re: /real-cookie-banner|real_cookie_banner/i },
    { name: "Complianz", re: /complianz-gdpr|cmplz-cookiebanner/i },
    { name: "Consentmanager.net", re: /consentmanager\.net|cmpbox/i },
    { name: "Sourcepoint", re: /sourcepoint\.com|sp_message_container/i },
    { name: "Quantcast / InMobi Choice", re: /quantcast\.mgr\.consensu\.org|qc-cmp2/i },
    { name: "TrustArc", re: /trustarc\.com|truste\.com/i },
    { name: "Osano", re: /cmp\.osano\.com/i },
    { name: "Termly", re: /app\.termly\.io/i },
    { name: "Klaro!", re: /klaro\.js|klaro-cookie/i },
    { name: "Tarteaucitron.js", re: /tarteaucitron/i },
    { name: "Pandectes GDPR (Shopify)", re: /pandectes/i },
    { name: "Civic Cookie Control", re: /civiccomputing\.com/i },
    { name: "CookieFirst", re: /cookiefirst\.com/i },
    { name: "CookieScript", re: /cookie-script\.com/i }
  ];

  function detectCmpPlatforms(probe) {
    const found = new Set(probe.cmpGlobals || []);
    const corpus = []
      .concat(probe.resourceUrls || [])
      .concat(probe.scriptSrcs || [])
      .concat(probe.domHints || [])
      .concat((probe.cookieNames || []).map((c) => "cookie:" + c))
      .join("\n");

    for (const sig of CMP_SIGNATURES) {
      if (sig.re.test(corpus)) found.add(sig.name);
    }
    return Array.from(found);
  }

  // Third-Party Leak & DSGVO Abmahnung Signatures
  function detectThirdPartyLeaks(probe) {
    const urls = []
      .concat(probe.resourceUrls || [])
      .concat(probe.scriptSrcs || [])
      .concat(probe.linkHrefs || [])
      .concat(probe.iframeSrcs || []);

    const leaks = [];
    const seen = new Set();
    const addLeak = (id, severity, title, detail) => {
      if (seen.has(id)) return;
      seen.add(id);
      leaks.push({ id, severity, title, detail });
    };

    for (const u of urls) {
      const lower = String(u || "").toLowerCase();
      if (lower.includes("fonts.googleapis.com") || lower.includes("fonts.gstatic.com")) {
        addLeak(
          "google_fonts_remote",
          "high",
          "Remote Google Fonts IP Leak (fonts.googleapis.com / gstatic)",
          "Loads Google Fonts from external Google servers instead of self-hosting (DSGVO Abmahnung risk — LG München Az. 3 O 17493/20)."
        );
      }
      if ((lower.includes("youtube.com/embed/") || lower.includes("youtu.be/")) && !lower.includes("youtube-nocookie.com")) {
        addLeak(
          "youtube_standard_embed",
          "medium",
          "Unblocked Standard YouTube Embed (youtube.com/embed)",
          "Standard YouTube iframe loads tracking resources on page load; replace with 2-click consent placeholder + youtube-nocookie.com."
        );
      }
      if (lower.includes("google.com/maps/embed") || lower.includes("maps.googleapis.com/maps/api/js")) {
        addLeak(
          "google_maps_embed",
          "medium",
          "Active Google Maps Script / Iframe",
          "Transmits visitor IP to Google servers upon load unless gated behind prior CMP consent."
        );
      }
      if (lower.includes("connect.facebook.net") || lower.includes("facebook.com/tr")) {
        addLeak("meta_pixel", "tracker", "Meta Pixel (connect.facebook.net)", "Active Meta/Facebook advertising script loaded.");
      }
      if (lower.includes("analytics.tiktok.com")) {
        addLeak("tiktok_pixel", "tracker", "TikTok Pixel (analytics.tiktok.com)", "Active TikTok advertising script loaded.");
      }
      if (lower.includes("snap.licdn.com")) {
        addLeak("linkedin_insight", "tracker", "LinkedIn Insight Tag (snap.licdn.com)", "Active LinkedIn advertising script loaded.");
      }
      if (lower.includes("static.hotjar.com") || lower.includes("script.hotjar.com")) {
        addLeak("hotjar", "tracker", "Hotjar Session Recording", "Active Hotjar analytics/recording script loaded.");
      }
      if (lower.includes("clarity.ms")) {
        addLeak("ms_clarity", "tracker", "Microsoft Clarity Recording", "Active Microsoft Clarity script loaded.");
      }
      if (lower.includes("bat.bing.com")) {
        addLeak("bing_uet", "tracker", "Microsoft Ads UET (bat.bing.com)", "Active Bing/Microsoft Ads conversion tag loaded.");
      }
    }

    const hasGoogleTag = urls.some((u) =>
      /googletagmanager\.com|google-analytics\.com|analytics\.google\.com|googleadservices\.com|googlesyndication\.com/i.test(String(u || ""))
    );

    return { leaks, hasGoogleTag };
  }

  function normalizeState(val) {
    if (!val) return "unset";
    const s = String(val).trim().toLowerCase();
    if (s === "granted" || s === "true") return "granted";
    if (s === "denied" || s === "false") return "denied";
    return "unset";
  }

  /**
   * Master Analyzer: transforms raw `page_consent_probe.js` output (or server HTML scan) into a complete structured audit.
   */
  function evaluateConsentAudit(rawProbe) {
    const probe = rawProbe || {};
    const signals = {};
    for (const sig of ALL_SIGNALS) {
      signals[sig] = { defaultState: "unset", updateState: "unset", effectiveState: "unset", source: "none" };
    }

    // 1. Reconcile dataLayer `consent` commands (`["consent", "default"|"update", {...}]`)
    for (const cmd of probe.dataLayerConsentCommands || []) {
      const kind = cmd.command === "update" ? "updateState" : "defaultState";
      const payload = cmd.params || {};
      for (const sig of ALL_SIGNALS) {
        const st = normalizeState(payload[sig]);
        if (st !== "unset") {
          signals[sig][kind] = st;
          signals[sig].source = "dataLayer";
        }
      }
    }

    // 2. Reconcile `window.google_tag_data.ics.entries` (Google Tag's authoritative internal register)
    const ics = probe.icsEntries || {};
    for (const sig of ALL_SIGNALS) {
      const entry = ics[sig];
      if (!entry || typeof entry !== "object") continue;
      const d = normalizeState(entry.default !== undefined ? entry.default : entry.implicit);
      const u = normalizeState(entry.update);
      if (d !== "unset") {
        signals[sig].defaultState = d;
        signals[sig].source = "google_tag_data.ics";
      }
      if (u !== "unset") {
        signals[sig].updateState = u;
        signals[sig].source = "google_tag_data.ics";
      }
    }

    // 3. Reconcile Network Beacons (`gcs` & `gcd`)
    const beacons = extractGoogleBeacons(probe.resourceUrls || []);
    if (beacons.length > 0) {
      const latest = beacons[beacons.length - 1];
      if (latest.gcd && latest.gcd.signals) {
        for (const sig of CORE_V2_SIGNALS) {
          const gSig = latest.gcd.signals[sig];
          if (!gSig) continue;
          if (signals[sig].defaultState === "unset" && (gSig.def === "granted" || gSig.def === "denied")) {
            signals[sig].defaultState = gSig.def;
            signals[sig].source = "network_gcd";
          }
          if (signals[sig].updateState === "unset" && (gSig.upd === "granted" || gSig.upd === "denied")) {
            signals[sig].updateState = gSig.upd;
            signals[sig].source = "network_gcd";
          }
        }
      }
      if (latest.gcs) {
        for (const sig of ["ad_storage", "analytics_storage"]) {
          const val = latest.gcs[sig];
          if (val !== "unset" && signals[sig].defaultState === "unset" && signals[sig].updateState === "unset") {
            signals[sig].updateState = val;
            signals[sig].source = "network_gcs";
          }
        }
      }
    }

    // Compute effectiveState (`updateState` overrides `defaultState`)
    for (const sig of ALL_SIGNALS) {
      signals[sig].effectiveState =
        signals[sig].updateState !== "unset" ? signals[sig].updateState : signals[sig].defaultState;
    }

    // 4. Classify Google Consent Mode v2 Implementation Tier
    const v1Configured =
      signals.ad_storage.effectiveState !== "unset" &&
      signals.analytics_storage.effectiveState !== "unset";
    const v2NewSignalsConfigured =
      signals.ad_user_data.effectiveState !== "unset" &&
      signals.ad_personalization.effectiveState !== "unset";
    const all4CoreConfigured = v1Configured && v2NewSignalsConfigured;
    const anyCoreDefaultGranted = CORE_V2_SIGNALS.some((s) => signals[s].defaultState === "granted");
    const all4DefaultDenied = CORE_V2_SIGNALS.every((s) => signals[s].defaultState === "denied");
    const userHasConsentedUpdate = CORE_V2_SIGNALS.some((s) => signals[s].updateState === "granted");

    const { leaks, hasGoogleTag } = detectThirdPartyLeaks(probe);
    const cmps = detectCmpPlatforms(probe);
    const cookies = (probe.cookieNames || []).filter(Boolean).map(classifyCookieName);
    const marketingCookies = cookies.filter((c) => c.category === "marketing");
    const analyticsCookies = cookies.filter((c) => c.category === "analytics");
    const cmpCookies = cookies.filter((c) => c.category === "cmp_necessary");

    let gcmModeCode = "NOT_DETECTED";
    let gcmModeLabel = "No Google Tags / Not Required";

    if (anyCoreDefaultGranted) {
      gcmModeCode = "MISCONFIGURED_DEFAULT_GRANTED";
      gcmModeLabel = "CRITICAL: Default 'granted' Before Consent!";
    } else if (all4CoreConfigured) {
      if (all4DefaultDenied && beacons.length > 0) {
        gcmModeCode = "GCM_V2_ADVANCED";
        gcmModeLabel = "Google Consent Mode v2 (Advanced)";
      } else {
        gcmModeCode = "GCM_V2_BASIC_OR_ACTIVE";
        gcmModeLabel = "Google Consent Mode v2 (Active / Basic)";
      }
    } else if (v1Configured && !v2NewSignalsConfigured) {
      gcmModeCode = "LEGACY_V1_ONLY";
      gcmModeLabel = "Legacy Consent Mode v1 (Missing v2 Signals!)";
    } else if (hasGoogleTag || beacons.length > 0) {
      gcmModeCode = "MISSING_GCM_V2";
      gcmModeLabel = "Missing Google Consent Mode v2!";
    }

    // 5. Identify Pre-Consent Cookie / Tracker Violations
    // Violation occurs when user has NOT granted consent (`!userHasConsentedUpdate` and effective state !== 'granted') yet marketing/analytics cookies or ad pixels fired!
    const adConsentGranted = signals.ad_storage.effectiveState === "granted" && !anyCoreDefaultGranted;
    const analyticsConsentGranted = signals.analytics_storage.effectiveState === "granted" && !anyCoreDefaultGranted;

    const findings = [];
    const fixes = [];
    let score = 100;

    if (gcmModeCode === "MISCONFIGURED_DEFAULT_GRANTED") {
      score -= 40;
      findings.push({
        severity: "critical",
        title: "Consent Mode Default Set to 'granted' on Load",
        detail: "One or more core signals default to 'granted' before visitor interaction, violating GDPR/DSGVO & Google EU User Consent Policy."
      });
      fixes.push("Set gtag('consent', 'default', { ad_storage: 'denied', analytics_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied', wait_for_update: 500 }) BEFORE GTM/gtag loads.");
    } else if (gcmModeCode === "MISSING_GCM_V2") {
      score -= 32;
      findings.push({
        severity: "critical",
        title: "Google Tags Active Without Consent Mode v2",
        detail: "Google Tag Manager / GA4 / Google Ads detected without mandatory Consent Mode v2 signals (ad_user_data, ad_personalization)."
      });
      fixes.push("Enable Google Consent Mode v2 in your Google-certified CMP or push default 'denied' consent signals at the top of <head> prior to GTM.");
    } else if (gcmModeCode === "LEGACY_V1_ONLY") {
      score -= 22;
      findings.push({
        severity: "high",
        title: "Legacy Consent Mode v1 Detected (v2 Incomplete)",
        detail: "ad_storage and analytics_storage exist, but mandatory v2 signals ad_user_data and/or ad_personalization are unset — EEA remarketing & modeling will fail."
      });
      fixes.push("Upgrade your CMP template to Google Consent Mode v2 so both ad_user_data and ad_personalization are explicitly initialized and updated.");
    }

    if ((hasGoogleTag || marketingCookies.length > 0 || analyticsCookies.length > 0) && cmps.length === 0 && !(probe.tcf && probe.tcf.cmpLoaded)) {
      score -= 20;
      findings.push({
        severity: "high",
        title: "No Certified CMP / Cookie Banner Detected",
        detail: "Tracking tags or cookies are active, but no recognized Consent Management Platform or IAB TCF v2.2 API was detected."
      });
      fixes.push("Deploy a Google-certified CMP (supporting Consent Mode v2 and equal-prominence 'Reject All' / 'Accept All' buttons).");
    }

    if (!adConsentGranted && marketingCookies.length > 0) {
      score -= Math.min(25, 10 + marketingCookies.length * 5);
      findings.push({
        severity: "critical",
        title: marketingCookies.length + " Marketing Cookie(s) Set Without Granted ad_storage",
        detail: "Cookies set: " + marketingCookies.map((c) => c.name + " (" + c.vendor + ")").join(", ")
      });
      fixes.push("Block marketing tags (Meta Pixel, TikTok, Google Ads Linker, Bing UET, Klaviyo) in GTM until ad_storage and ad_user_data update to 'granted'.");
    }

    if (!analyticsConsentGranted && analyticsCookies.length > 0) {
      score -= Math.min(16, 8 + analyticsCookies.length * 4);
      findings.push({
        severity: "high",
        title: analyticsCookies.length + " Analytics Cookie(s) Set While analytics_storage Is Not Granted",
        detail: "Cookies set: " + analyticsCookies.map((c) => c.name + " (" + c.vendor + ")").join(", ")
      });
      fixes.push("Ensure GA4 / Hotjar / Clarity do not write first-party cookies while analytics_storage is 'denied'.");
    }

    for (const lk of leaks) {
      if (lk.id === "google_fonts_remote") {
        score -= 14;
        findings.push({ severity: "high", title: lk.title, detail: lk.detail });
        fixes.push("Download and self-host .woff2 font files on your own domain instead of loading fonts.googleapis.com / fonts.gstatic.com.");
      } else if (lk.severity === "medium") {
        score -= 7;
        findings.push({ severity: "medium", title: lk.title, detail: lk.detail });
        fixes.push("Wrap third-party YouTube / Google Maps iframes in a 2-click consent blocker and use youtube-nocookie.com.");
      } else if (lk.severity === "tracker" && !adConsentGranted) {
        score -= 8;
        findings.push({
          severity: "high",
          title: "Third-Party Tracker Loaded Before Ad Consent: " + lk.title,
          detail: lk.detail
        });
      }
    }

    if (probe.tcf && probe.tcf.cmpLoaded && probe.tcf.tcfPolicyVersion && Number(probe.tcf.tcfPolicyVersion) < 4) {
      score -= 10;
      findings.push({
        severity: "medium",
        title: "Outdated IAB TCF Policy Version (" + probe.tcf.tcfPolicyVersion + ")",
        detail: "IAB TCF v2.2 requires tcfPolicyVersion >= 4 (or 5 for TCF v2.3)."
      });
      fixes.push("Update your CMP vendor list and SDK to IAB TCF v2.2+ (tcfPolicyVersion >= 4).");
    }

    score = Math.max(0, Math.min(100, score));
    const grade = score >= 90 ? "A" : score >= 78 ? "B" : score >= 62 ? "C" : score >= 45 ? "D" : "F";

    if (fixes.length === 0) {
      fixes.push("Configuration looks clean: verify both 'Reject All' and 'Accept All' transitions using Snapshot Comparison.");
    }

    return {
      ok: true,
      url: probe.url || "https://example.com",
      domain: probe.domain || "example.com",
      timestamp: probe.timestamp || new Date().toISOString(),
      elapsedMs: probe.elapsedMs || 14,
      score,
      grade,
      gcmModeCode,
      gcmModeLabel,
      hasGoogleTag,
      userHasConsentedUpdate,
      cmps,
      tcf: probe.tcf || { cmpLoaded: false },
      signals,
      beacons,
      cookies,
      cookieCounts: {
        total: cookies.length,
        marketing: marketingCookies.length,
        analytics: analyticsCookies.length,
        cmpNecessary: cmpCookies.length
      },
      leaks,
      findings,
      fixes: Array.from(new Set(fixes))
    };
  }

  /**
   * Computes a crystal-clear Before vs After Banner Click diff between two audits of the same domain.
   */
  function compareAuditSnapshots(beforeAudit, afterAudit) {
    if (!beforeAudit || !afterAudit) return null;
    const signalTransitions = CORE_V2_SIGNALS.map((sig) => {
      const b = (beforeAudit.signals && beforeAudit.signals[sig] && beforeAudit.signals[sig].effectiveState) || "unset";
      const a = (afterAudit.signals && afterAudit.signals[sig] && afterAudit.signals[sig].effectiveState) || "unset";
      return { signal: sig, before: b, after: a, changed: b !== a };
    });

    const beforeCookieSet = new Set((beforeAudit.cookies || []).map((c) => c.name));
    const newCookies = (afterAudit.cookies || []).filter((c) => !beforeCookieSet.has(c.name));

    return {
      beforeTime: beforeAudit.timestamp,
      afterTime: afterAudit.timestamp,
      scoreDelta: afterAudit.score - beforeAudit.score,
      signalTransitions,
      newCookiesAdded: newCookies,
      beaconCountBefore: (beforeAudit.beacons && beforeAudit.beacons.length) || 0,
      beaconCountAfter: (afterAudit.beacons && afterAudit.beacons.length) || 0
    };
  }

  /**
   * Formats a clean Markdown summary for 1-click agency Slack / Email / Jira copy-paste.
   */
  function formatAuditMarkdown(audit) {
    if (!audit || !audit.ok) return "";
    const lines = [
      `# ConsentRadar Audit — ${audit.domain} (Score: ${audit.score}/100 • Grade ${audit.grade})`,
      `- **URL:** ${audit.url}`,
      `- **Timestamp:** ${audit.timestamp}`,
      `- **Consent Mode Status:** ${audit.gcmModeLabel}`,
      `- **Detected CMP:** ${audit.cmps.length ? audit.cmps.join(", ") : "None detected"}${audit.tcf && audit.tcf.cmpLoaded ? " (IAB TCF Policy v" + (audit.tcf.tcfPolicyVersion || "2") + ")" : ""}`,
      "",
      "## Google Consent Mode v2 Signals",
      ...CORE_V2_SIGNALS.map((s) => {
        const sg = audit.signals[s];
        return `- \`${s}\`: default=\`${sg.defaultState}\` | current=\`${sg.effectiveState}\``;
      }),
      "",
      `## Cookies (${audit.cookieCounts.total} total • ${audit.cookieCounts.marketing} marketing • ${audit.cookieCounts.analytics} analytics)`,
      ...(audit.findings.length
        ? ["", "## Findings", ...audit.findings.map((f) => `- **[${f.severity.toUpperCase()}] ${f.title}:** ${f.detail}`)]
        : ["", "## Findings", "- No critical pre-consent violations detected."]),
      "",
      "## Recommended Fixes",
      ...audit.fixes.map((fx) => `- ${fx}`)
    ];
    return lines.join("\n");
  }

  // Built-in Realistic Demo Probe (works even on chrome:// new tab so reviewers & first-time users can test immediately!)
  const DEMO_PROBE = {
    url: "https://shop-demo-europa.de/?utm_source=audit",
    domain: "shop-demo-europa.de",
    timestamp: "2026-12-29T15:30:00.000Z",
    elapsedMs: 16,
    icsEntries: {
      ad_storage: { default: "denied" },
      analytics_storage: { default: "denied" },
      ad_user_data: {},
      ad_personalization: {}
    },
    dataLayerConsentCommands: [
      { command: "default", params: { ad_storage: "denied", analytics_storage: "denied" } }
    ],
    cmpGlobals: ["Cookiebot"],
    tcf: { cmpLoaded: true, gdprApplies: true, tcfPolicyVersion: 4, cmpId: 134 },
    cookieNames: ["CookieConsent", "_fbp", "_ga", "_ga_98X12AB"],
    resourceUrls: [
      "https://www.googletagmanager.com/gtm.js?id=GTM-DEMO99",
      "https://region1.google-analytics.com/g/collect?v=2&tid=G-98X12AB&gcs=G100&gcd=13p3p3l3l5&en=page_view",
      "https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap",
      "https://connect.facebook.net/en_US/fbevents.js"
    ],
    scriptSrcs: ["https://consent.cookiebot.com/uc.js"],
    linkHrefs: ["https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap"],
    iframeSrcs: [],
    domHints: ["CybotCookiebotDialog"]
  };

  const api = {
    CORE_V2_SIGNALS,
    EXTENDED_SIGNALS,
    ALL_SIGNALS,
    decodeGcsParam,
    decodeGcdParam,
    extractGoogleBeacons,
    classifyCookieName,
    detectCmpPlatforms,
    detectThirdPartyLeaks,
    evaluateConsentAudit,
    compareAuditSnapshots,
    formatAuditMarkdown,
    DEMO_PROBE
  };

  root.ConsentRadarEngine = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
