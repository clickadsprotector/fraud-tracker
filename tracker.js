(function () {
  "use strict";

  // v12.4 (2026-12-12): datacenter list rebuilt (hosting only, no Cloudflare);
  // "no activity" signals alone no longer mark a visitor as a bot.
  // v12.3 (2026-12-12): fixes lost rows on quick exit (pagehide) and trims
  // the v12.2 datacenter additions. Storage keys and fingerprint unchanged.
  // v12.2 (2026-12-12) = v12.1 guard fix + ADDITIONAL_DATACENTER_PREFIXES
  // below (non-Google, precise provider ranges only — see note there).
  // v12.1 GUARD FIX ONLY (2026-12-12) — no scoring, fingerprint,
  // honeypot, conversion or datacenter-list change. Only the
  // single-send guard is fixed, so one GCLID = one row, even on
  // iOS BFCache restore or double script load. Early ms send and
  // 20s send both still work; the second one is now suppressed.
  if (window._ftTrackerLoaded) return;
  window._ftTrackerLoaded = true;

  // ============================================================
  //  TRACKER v12.4 — 2026-12-12 (based on v12.1 guard fix + v12 2026-07-09)
  //  v12 CHANGE: trimmed DATACENTER_PREFIXES (see block below) —
  //  root-caused as part of the Jul 5-6 real-customer blocking
  //  incident. Full writeup: clickadsprotector/Fraud-Detection-Engine
  //  fraud_agent.py header comment (V20.4).
  //  v11 (Jul 5-6): added EDGE_IP (_ftIP/_ftCountry from Cloudflare
  //  middleware CF-Connecting-IP), conversion tracking (phone/
  //  whatsapp/form), active-time + entropy scoring.
  // ============================================================

  var EDGE_URL = "https://dcqppxhrahpwqtobgsfo.supabase.co/functions/v1/fraud-ingest";
  var CONV_URL = "https://dcqppxhrahpwqtobgsfo.supabase.co/functions/v1/conversion-ingest";

  var WEBSITE_NAME = "";
  var CLIENT_TOKEN = "";

  if (window._ftSite && window._ftKey) {
    WEBSITE_NAME = window._ftSite;
    CLIENT_TOKEN = window._ftKey;
  }

  if (!CLIENT_TOKEN) {
    var scriptEl = document.currentScript || (function () {
      var tags = document.getElementsByTagName("script");
      return tags[tags.length - 1];
    })();
    var scriptSrc = scriptEl ? scriptEl.src : "";
    try {
      var qIdx = scriptSrc.indexOf("?");
      if (qIdx !== -1) {
        new URLSearchParams(scriptSrc.slice(qIdx + 1)).forEach(function (v, k) {
          if (k === "site") WEBSITE_NAME = v;
          if (k === "key")  CLIENT_TOKEN = v;
        });
      }
      if (!CLIENT_TOKEN && scriptEl) {
        WEBSITE_NAME = scriptEl.getAttribute("data-site") || WEBSITE_NAME;
        CLIENT_TOKEN = scriptEl.getAttribute("data-key")  || CLIENT_TOKEN;
      }
    } catch (e) {}
  }

  if (!CLIENT_TOKEN || !WEBSITE_NAME || WEBSITE_NAME === "Unknown") return;

  var EDGE_IP      = (window._ftIP && window._ftIP !== "Unknown") ? window._ftIP : null;
  var EDGE_COUNTRY = window._ftCountry || "";

  var urlParams = new URLSearchParams(window.location.search);
  var rawGclid  = urlParams.get("gclid");
  var rawWbraid = urlParams.get("wbraid") || urlParams.get("gbraid");
  var gclid     = rawGclid || rawWbraid;

  if (!gclid) return;
  if (rawGclid && (rawGclid.length < 20 || rawGclid.toLowerCase().startsWith("gtm_"))) return;
  if (!rawGclid && rawWbraid && rawWbraid.length < 10) return;
  if (/test|fake|demo/i.test(gclid) || document.cookie.indexOf("__TAG_ASSISTANT") !== -1) return;

  var SESSION_KEY = "ftv11_" + gclid;

  // Ad context from the keyword tool's final URL suffix. `loc` is Google's
  // PHYSICAL location of the clicker (criterion id), set by Google, not by the
  // browser - so comparing it with the IP country is one of the cleanest fraud
  // signals there is: a click Google places in Dubai whose IP sits in another
  // country is a VPN, a proxy or a click farm.
  var AD_CTX = {
    cid:  (urlParams.get("cid")  || "").slice(0, 32),
    agid: (urlParams.get("agid") || "").slice(0, 32),
    kw:   (urlParams.get("kw")   || "").slice(0, 160),
    mt:   (urlParams.get("mt")   || "").slice(0, 8),
    dev:  (urlParams.get("dev")  || "").slice(0, 8),
    loc:  (urlParams.get("loc")  || "").slice(0, 32),
    net:  (urlParams.get("net")  || "").slice(0, 8)
  };
  function withAd(o) {
    for (var k in AD_CTX) { if (AD_CTX[k]) o[k] = AD_CTX[k]; }
    return o;
  }
  if (sessionStorage.getItem(SESSION_KEY)) return;

  var UA       = navigator.userAgent;
  var UA_LOWER = UA.toLowerCase();

  var LEGIT_BOTS = ["googlebot","adsbot-google","mediapartners-google",
                    "google-inspectiontool","bingbot","yandexbot"];
  if (LEGIT_BOTS.some(function (b) { return UA_LOWER.indexOf(b) !== -1; })) return;

  // ── Datacenter list (v12.4, rebuilt 2026-12-12) ──
  // Built from public IP-ownership data: only hosting / cloud / VPN-server
  // companies. Ranges shared with home or office ISPs were cut out.
  // Cloudflare (104.16-28, 172.64-71) is NOT listed on purpose: real users
  // on WARP / iCloud Private Relay arrive from it.
  // Do not add back broad catch-alls ("3.", "34.", "52." etc.).
  var DATACENTER_PREFIXES = [
    "51.68.","51.75.","51.77.","51.89.","54.36.","54.38.","91.121.","94.23.",
    "95.211.","176.31.","104.131.","104.236.","107.170.","128.199.","134.209.","138.197.",
    "138.68.","139.59.","142.93.","159.65.","159.89.","165.22.","167.99.","178.128.",
    "188.166.","206.189.","45.32.","45.76.","45.77.","108.61.","45.79.","139.162.",
    "172.104.","5.9.","5.161.","65.108.","78.46.","88.99.","95.216.","116.202.",
    "116.203.","135.181.","136.243.","138.201.","144.76.","148.251.","157.90.","159.69.",
    "162.55.","167.235.","168.119.","176.9.","178.63.","195.201.","140.238.","129.146.",
    "132.145.","138.1.","144.24.","150.136.","152.67.","47.75.","47.88.","47.89.",
    "47.90.","47.91.","47.92.","47.93.","47.94.","47.95.","47.96.","47.97.",
    "47.98.","47.99.","47.100.","47.101.","43.128.","43.129.","43.130.","43.131.",
    "43.132.","43.133.","43.134.","43.135.","43.136.","43.137.","43.138.","43.139.",
    "119.3.","121.36."
  ];

  // Where a company owns only part of a block, list the exact range.
  var DATACENTER_RANGES = [
    "143.110.128.0/17","207.154.192.0/18","45.63.0.0/17","66.42.32.0/19",
    "66.42.64.0/18","104.156.224.0/19","149.28.8.0/21","149.28.16.0/20",
    "149.28.32.0/19","149.28.64.0/18","149.28.128.0/17","155.138.128.0/17",
    "207.246.64.0/18","45.33.0.0/17","45.33.152.0/24","45.33.154.0/24",
    "45.33.158.0/23","45.56.64.0/18","66.175.208.0/20","96.126.96.0/19",
    "96.126.128.0/24","96.126.160.0/24","96.126.172.0/23","96.126.178.0/24",
    "96.126.184.0/22","173.230.128.0/19","23.88.0.0/17","128.140.0.0/17",
    "188.34.128.0/17","213.239.192.0/18","162.120.0.0/23","162.120.4.0/22",
    "162.120.68.0/22","162.253.82.0/23","185.220.22.0/24","185.220.68.0/22",
    "185.220.196.0/24","185.195.12.0/23","185.195.16.0/22","185.195.56.0/22",
    "185.195.64.0/24","185.195.66.0/24","185.195.104.0/22","185.195.200.0/22",
    "185.195.212.0/22","185.195.220.0/22","194.163.16.0/20","194.163.32.0/20",
    "194.163.128.0/18","194.163.240.0/20","207.180.13.0/24","207.180.21.0/24",
    "207.180.192.0/18","64.237.32.0/19","192.3.0.0/19","192.3.32.0/23",
    "192.3.34.0/24","192.3.36.0/22","192.3.41.0/24","192.3.42.0/23",
    "192.3.44.0/22","192.3.48.0/20","192.3.64.0/24","192.3.67.0/24",
    "192.3.68.0/24","192.3.70.0/24","192.3.73.0/24","192.3.76.0/24",
    "192.3.80.0/22","192.3.84.0/23","192.3.86.0/24","192.3.88.0/21",
    "192.3.96.0/22","192.3.100.0/23","192.3.103.0/24","192.3.104.0/21",
    "192.3.112.0/20","192.3.128.0/19","192.3.160.0/21","192.3.168.0/22",
    "192.3.172.0/23","192.3.176.0/21","192.3.185.0/24","192.3.186.0/23",
    "192.3.188.0/22","192.3.192.0/21","192.3.201.0/24","192.3.202.0/23",
    "192.3.204.0/22","192.3.208.0/20","192.3.225.0/24","192.3.226.0/23",
    "192.3.228.0/22","192.3.232.0/21","192.3.240.0/20","193.187.108.0/23",
    "193.187.128.0/23","193.187.132.0/24","193.187.148.0/24","193.187.150.0/23",
    "193.188.1.0/24","185.220.100.0/22"
  ];

  function ipToNumber(ip) {
    var p = ip.split(".");
    if (p.length !== 4) return NaN; // IPv6 is not matched
    return (+p[0]) * 16777216 + (+p[1]) * 65536 + (+p[2]) * 256 + (+p[3]);
  }

  function isDataCenterIP(ip) {
    if (!ip || ip === "Unknown") return false;
    if (DATACENTER_PREFIXES.some(function (p) { return ip.indexOf(p) === 0; })) return true;
    var n = ipToNumber(ip);
    return DATACENTER_RANGES.some(function (r) {
      var parts = r.split("/");
      var base = ipToNumber(parts[0]);
      return n >= base && n < base + Math.pow(2, 32 - Number(parts[1]));
    });
  }

  function isHardwareBot() {
    return (
      navigator.webdriver === true ||
      !!window._phantom ||
      UA_LOWER.indexOf("headlesschrome") !== -1
    );
  }

  var noLangs = !navigator.languages || navigator.languages.length === 0;

  if (isHardwareBot()) {
    var ghostPayload = {
      key:          CLIENT_TOKEN,
      website:      WEBSITE_NAME,
      gclid:        gclid,
      ip:           EDGE_IP || "Unknown",
      device_id:    "ghost-ua-detected",
      is_bot:       "True",
      time_on_page: "0",
      score:        "100",
      interactions: "0",
      scroll_depth: "0",
      is_vpn:       "0",
      country:      EDGE_COUNTRY || "Bot",
      ua:           UA.substring(0, 200)
    };
    var ghostUrl = EDGE_URL + "?" + new URLSearchParams(withAd(ghostPayload)).toString();
    if (navigator.sendBeacon) navigator.sendBeacon(ghostUrl);
    else new Image().src = ghostUrl;
    sessionStorage.setItem(SESSION_KEY, "1");
    return;
  }

  // ── Active time tracking (tab background time exclude) ──
  var activeTime   = 0;
  var lastVisible  = performance.now();
  var initTime     = performance.now();

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") {
      activeTime += performance.now() - lastVisible;
    } else {
      lastVisible = performance.now();
    }
  });

  function getActiveTime() {
    var current = (document.visibilityState === "hidden")
      ? activeTime
      : activeTime + (performance.now() - lastVisible);
    return Math.round(current / 1000);
  }

  // ── Interaction tracking ──
  var interactionCount      = 0;
  var scrollDepth           = 0;
  var touchMoveCount        = 0;
  var firstInteractMs       = null;
  var firstNonScrollMs      = null;
  var mousePoints           = 0;
  var lastMouseX            = -1;
  var lastMouseY            = -1;
  var touchDetected         = false;
  var keyDetected           = false;
  var mouseMovements        = [];
  var clickTimings          = [];
  var honeypotTriggered     = false;

  function recordInteraction(type) {
    interactionCount++;
    var now = performance.now();
    if (firstInteractMs === null) firstInteractMs = now - initTime;
    if (type !== "scroll" && firstNonScrollMs === null) firstNonScrollMs = now - initTime;
    if (type === "touch" || type === "touchmove") touchDetected = true;
    if (type === "key") keyDetected = true;
  }

  window.addEventListener("mousemove", function (e) {
    var dx = Math.abs(e.clientX - lastMouseX);
    var dy = Math.abs(e.clientY - lastMouseY);
    if (dx + dy > 50) {
      mousePoints++;
      mouseMovements.push({ x: e.clientX, y: e.clientY, t: performance.now() });
      if (mouseMovements.length > 30) mouseMovements.shift();
      lastMouseX = e.clientX;
      lastMouseY = e.clientY;
      recordInteraction("mouse");
    }
  });

  window.addEventListener("scroll", function () {
    var scrollable = Math.max(
      document.body.scrollHeight        || 0,
      document.documentElement.scrollHeight || 0
    ) - window.innerHeight;
    var d;
    if (scrollable <= 0) {
      d = 100;
    } else {
      d = Math.round((window.scrollY / scrollable) * 100);
      if (d > 100) d = 100;
      if (d < 0)   d = 0;
    }
    if (d > scrollDepth) scrollDepth = d;
    recordInteraction("scroll");
  }, { passive: true });

  window.addEventListener("click", function () {
    clickTimings.push(performance.now() % 100);
    if (clickTimings.length > 10) clickTimings.shift();
    recordInteraction("click");
  });

  window.addEventListener("keydown",    function () { recordInteraction("key"); });
  window.addEventListener("touchstart", function () { recordInteraction("touch"); }, { passive: true });
  window.addEventListener("touchmove",  function () {
    touchMoveCount++;
    recordInteraction("touchmove");
  }, { passive: true });

  // ── Mouse entropy (bots move in straight lines) ──
  function getMouseEntropy() {
    if (mouseMovements.length < 6) return 1;
    var angles = [];
    for (var i = 1; i < mouseMovements.length - 1; i++) {
      var dx1 = mouseMovements[i].x   - mouseMovements[i - 1].x;
      var dy1 = mouseMovements[i].y   - mouseMovements[i - 1].y;
      var dx2 = mouseMovements[i + 1].x - mouseMovements[i].x;
      var dy2 = mouseMovements[i + 1].y - mouseMovements[i].y;
      if (dx1 === 0 && dy1 === 0) continue;
      if (dx2 === 0 && dy2 === 0) continue;
      angles.push(Math.abs(Math.atan2(dy2, dx2) - Math.atan2(dy1, dx1)));
    }
    if (angles.length === 0) return 1;
    return angles.reduce(function (s, a) { return s + a; }, 0) / angles.length;
  }

  // ── Click timing (bots click on round milliseconds) ──
  function hasRobotClickTimings() {
    if (clickTimings.length < 3) return false;
    var roundCount = clickTimings.filter(function (t) {
      return t < 5 || (t > 45 && t < 55) || t > 95;
    }).length;
    return (roundCount / clickTimings.length) > 0.7;
  }

  // ── Improved fingerprint (stable across sessions) ──
  function buildFingerprint() {
    var cv  = document.createElement("canvas");
    var ctx = cv.getContext("2d");
    ctx.textBaseline = "top";
    ctx.font         = "14px Arial";
    ctx.fillStyle    = "#f60";
    ctx.fillRect(125, 1, 62, 20);
    ctx.fillStyle    = "#069";
    ctx.fillText("TrackerV11", 2, 15);

    var plugins = "";
    try {
      plugins = Array.prototype.slice.call(navigator.plugins || [])
        .map(function (p) { return p.name; }).sort().join(",");
    } catch (e) {}

    var tz      = "";
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}

    var memory  = navigator.deviceMemory        || 0;
    var cores   = navigator.hardwareConcurrency || 0;

    var raw = cv.toDataURL()
            + UA
            + screen.width + "x" + screen.height
            + new Date().getTimezoneOffset()
            + cores + memory + tz + plugins;

    var hash = 0;
    for (var i = 0; i < raw.length; i++)
      hash = ((hash << 5) - hash) + raw.charCodeAt(i);
    return "DEV-" + Math.abs(hash).toString(16);
  }

  var deviceId = null;
  try { deviceId = localStorage.getItem("ftv11_device"); } catch (e) {}
  if (!deviceId) {
    deviceId = buildFingerprint();
    try { localStorage.setItem("ftv11_device", deviceId); } catch (e) {}
  }

  // ── Honeypot injection ──
  function injectHoneypot() {
    document.querySelectorAll("form").forEach(function (form) {
      if (form.querySelector(".ftv11-hp")) return;
      var hp       = document.createElement("input");
      hp.type      = "text";
      hp.name      = "website";
      hp.className = "ftv11-hp";
      hp.style.cssText = "position:absolute;left:-9999px;opacity:0;height:0;width:0;";
      hp.tabIndex  = -1;
      hp.autocomplete = "off";
      form.appendChild(hp);
      form.addEventListener("submit", function () {
        if (hp.value !== "") honeypotTriggered = true;
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", injectHoneypot);
  } else {
    injectHoneypot();
  }

  // ── IP + conversion state ──
  var ipData      = { ip: "Unknown", vpn: "0", country: "" };
  var ipReady     = false;
  var convSent    = {};
  var convPending = [];

  function flushPendingConversions() {
    while (convPending.length > 0) {
      _doSendConversion(convPending.shift());
    }
  }

  function _doSendConversion(type) {
    if (convSent[type]) return;
    if (interactionCount < 1 && scrollDepth === 0 && !touchDetected) return;
    convSent[type] = true;
    var url = CONV_URL + "?" + new URLSearchParams({
      key:       CLIENT_TOKEN,
      gclid:     gclid,
      website:   WEBSITE_NAME,
      type:      type,
      ip:        ipData.ip,
      device_id: deviceId
    }).toString();
    if (navigator.sendBeacon) navigator.sendBeacon(url);
    else new Image().src = url;
  }

  function sendConversion(type) {
    if (convSent[type]) return;
    if (ipReady) {
      _doSendConversion(type);
    } else {
      if (convPending.indexOf(type) === -1) convPending.push(type);
    }
  }

  function bindConversions() {
    document.querySelectorAll('a[href^="tel:"]').forEach(function (el) {
      el.addEventListener("click", function () { sendConversion("phone"); });
    });
    document.querySelectorAll('a[href*="wa.me"], a[href*="whatsapp"]').forEach(function (el) {
      el.addEventListener("click", function () { sendConversion("whatsapp"); });
    });
    document.querySelectorAll("form").forEach(function (form) {
      form.addEventListener("submit", function () {
        var hp = form.querySelector(".ftv11-hp");
        if (hp && hp.value !== "") return;
        sendConversion("form");
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindConversions);
  } else {
    bindConversions();
  }

  // ── IP fetch ──
  function fetchIP() {
    if (EDGE_IP) {
      ipData.ip      = EDGE_IP;
      ipData.country = EDGE_COUNTRY || ipData.country;
      ipReady        = true;
      flushPendingConversions();
      if (isDataCenterIP(ipData.ip)) sendData();
      return;
    }
    fetch("https://cloudflare.com/cdn-cgi/trace", { signal: AbortSignal.timeout(3000) })
      .then(function (r) { return r.text(); })
      .then(function (txt) {
        var obj = {};
        txt.split("\n").forEach(function (l) {
          var p = l.split("=");
          if (p.length === 2) obj[p[0].trim()] = p[1].trim();
        });
        if (obj.ip) { ipData.ip = obj.ip; ipData.country = obj.loc || ""; }
      })
      .catch(function () {})
      .finally(function () {
        ipReady = true;
        flushPendingConversions();
        if (isDataCenterIP(ipData.ip)) sendData();
      });
  }
  fetchIP();

  // ── Score calculation ──
  function calculateScore(timeOnPage) {
    var s = 0;

    if (isHardwareBot())                                                           s += 100;
    if (isDataCenterIP(ipData.ip))                                                 s += 80;
    if (honeypotTriggered)                                                         s += 80;
    if (noLangs)                                                                   s += 20;
    // v12.4: these three all mean "did nothing yet", so together they are
    // capped at 40 (below the bot line of 50). Someone who only reads is not
    // a bot; with any other signal they still cross 50.
    var idle = 0;
    if (interactionCount === 0 && touchMoveCount === 0 && timeOnPage > 4)         idle += 30;
    if (scrollDepth === 0 && timeOnPage > 8)                                      idle += 20;
    if (!touchDetected && !keyDetected && interactionCount < 2 && timeOnPage > 6) idle += 15;
    s += Math.min(idle, 40);
    if (firstNonScrollMs !== null && firstNonScrollMs < 250)                      s += 30;

    if (mousePoints > 5 && getMouseEntropy() < 0.1)                               s += 25;
    if (hasRobotClickTimings())                                                    s += 20;

    return Math.min(s, 100);
  }

  // ── Main send ──
  var dataSent  = false;
  var finalUrl  = "";
  var sendTimer = null; // v12.1: so pageshow can cancel the 20s timer

  function sendData() {
    if (dataSent || sessionStorage.getItem(SESSION_KEY)) return;
    if (!ipReady) { setTimeout(sendData, 1000); return; }

    dataSent = true;
    sessionStorage.setItem(SESSION_KEY, "1");

    var timeOnPage = getActiveTime();
    var finalScore = calculateScore(timeOnPage);
    var finalIsBot = finalScore >= 50 ? "True" : "False";

    finalUrl = EDGE_URL + "?" + new URLSearchParams(withAd({
      key:          CLIENT_TOKEN,
      ip:           ipData.ip,
      gclid:        gclid,
      website:      WEBSITE_NAME,
      device_id:    deviceId,
      is_bot:       finalIsBot,
      time_on_page: String(timeOnPage),
      score:        String(finalScore),
      interactions: String(interactionCount),
      scroll_depth: String(scrollDepth),
      is_vpn:       ipData.vpn,
      country:      ipData.country,
      ua:           UA.substring(0, 200)
    })).toString();

    if (navigator.sendBeacon) navigator.sendBeacon(finalUrl);
    else new Image().src = finalUrl;
  }

  // ── iOS BFCache-safe pagehide ──
  // v12.3: v12.1/v12.2 marked the GCLID as sent here and then called
  // sendData(), which returned early - so quick exits were never logged.
  // sendData() uses sendBeacon (works on unload and BFCache) and has its
  // own single-send guard, so nothing else is needed.
  window.addEventListener("pagehide", function () { sendData(); });

  // v12.1: BFCache restore — if this GCLID was already sent,
  // cancel the 20s timer, send nothing again.
  window.addEventListener("pageshow", function (e) {
    if (e.persisted && (dataSent || sessionStorage.getItem(SESSION_KEY))) {
      try { clearTimeout(sendTimer); } catch (ex) {}
    }
  });

  window.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") sendData();
  });

  sendTimer = setTimeout(sendData, 20000);

})();
