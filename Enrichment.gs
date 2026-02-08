// Enrichment.gs - VirusTotal API lookups
// API key should be set in Script Properties as "VT_API_KEY"
// Free tier limits: 4 req/min, 500/day

var VT_BASE = "https://www.virustotal.com/api/v3";

var VT_CACHE_TTL = 600; // 10 min cache so we don't hammer the API

/** Check sender domain + up to 3 URLs from the email body */
function enrichEmail(emailData) {
  var apiKey = getVtApiKey();
  if (!apiKey) return [];

  var signals = [];
  var senderDomain = extractDomain(emailData.from);

  var domainResult = vtCheckDomain(apiKey, senderDomain);
  if (domainResult && domainResult.malicious > 0) {
    signals.push({
      label: "Sender domain flagged by VirusTotal",
      detail: senderDomain + " — " + domainResult.malicious + " security vendor(s) flagged it",
      weight: 30,
      category: "Enrichment"
    });
  }

  // only check 3 URLs max, otherwise we'd burn through VT's rate limit
  var urls = extractUrls(emailData.body);
  var urlsToCheck = urls.slice(0, 3);

  for (var i = 0; i < urlsToCheck.length; i++) {
    var urlResult = vtCheckUrl(apiKey, urlsToCheck[i]);
    if (urlResult && urlResult.malicious > 0) {
      signals.push({
        label: "Malicious URL detected",
        detail: truncateUrl(urlsToCheck[i]) + " — " + urlResult.malicious + " vendor(s) flagged it",
        weight: 30,
        category: "Enrichment"
      });
    }
  }

  return signals;
}

/** Returns { malicious, suspicious } counts or null */
function vtCheckDomain(apiKey, domain) {
  var cacheKey = "vt_domain_" + domain;
  var cached = getCachedResult(cacheKey);
  if (cached) return cached;

  try {
    var response = UrlFetchApp.fetch(VT_BASE + "/domains/" + domain, {
      headers: { "x-apikey": apiKey },
      muteHttpExceptions: true
    });

    if (response.getResponseCode() !== 200) {
      Logger.log("VT domain check failed: " + response.getResponseCode());
      return null;
    }

    var data = JSON.parse(response.getContentText());
    var stats = data.data.attributes.last_analysis_stats || {};
    var result = {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0
    };

    setCachedResult(cacheKey, result);
    return result;
  } catch (err) {
    Logger.log("VT domain error: " + err.message);
    return null;
  }
}

/** Same as vtCheckDomain but for URLs. VT identifies URLs by base64(url) without padding. */
function vtCheckUrl(apiKey, url) {
  var urlId = Utilities.base64Encode(url).replace(/=+$/, ""); // strip padding
  var cacheKey = "vt_url_" + urlId.substring(0, 50);

  var cached = getCachedResult(cacheKey);
  if (cached) return cached;

  try {
    var response = UrlFetchApp.fetch(VT_BASE + "/urls/" + urlId, {
      headers: { "x-apikey": apiKey },
      muteHttpExceptions: true
    });

    if (response.getResponseCode() === 404) {
      return null; // not in VT's database, that's fine
    }

    if (response.getResponseCode() !== 200) {
      Logger.log("VT URL check failed: " + response.getResponseCode());
      return null;
    }

    var data = JSON.parse(response.getContentText());
    var stats = data.data.attributes.last_analysis_stats || {};
    var result = {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0
    };

    setCachedResult(cacheKey, result);
    return result;
  } catch (err) {
    Logger.log("VT URL error: " + err.message);
    return null;
  }
}

// caching to avoid redundant API calls
function getCachedResult(key) {
  var cache = CacheService.getUserCache();
  var val = cache.get(key);
  return val ? JSON.parse(val) : null;
}

function setCachedResult(key, result) {
  var cache = CacheService.getUserCache();
  cache.put(key, JSON.stringify(result), VT_CACHE_TTL);
}

function getVtApiKey() {
  return PropertiesService.getScriptProperties().getProperty("VT_API_KEY");
}

// run this once from the script editor to save your API key
function setVtApiKey(key) {
  PropertiesService.getScriptProperties().setProperty("VT_API_KEY", key);
}

function truncateUrl(url) {
  if (url.length > 60) {
    return url.substring(0, 57) + "...";
  }
  return url;
}
