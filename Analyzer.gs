// Analyzer.gs - heuristic checks on the email content and headers
// Each check returns signal objects with { label, detail, weight, category }

// known URL shorteners used a lot in phishing
var SHORTENER_DOMAINS = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
  "buff.ly", "adf.ly", "bl.ink", "lnkd.in", "rb.gy", "cutt.ly",
  "shorturl.at", "tiny.cc"
];

// file types you really shouldn't be getting via email
var DANGEROUS_EXTENSIONS = [
  ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js",
  ".wsf", ".msi", ".dll", ".docm", ".xlsm", ".pptm", ".iso", ".img"
];

// common phishing bait phrases
var URGENCY_PHRASES = [
  "act now", "urgent", "immediately", "verify your account",
  "suspended", "confirm your identity", "click here",
  "unusual activity", "unauthorized", "expire", "limited time",
  "final warning", "account will be closed", "security alert",
  "update your payment", "won a prize", "congratulations you",
  "action required"
];

/** Runs all the heuristic checks on the email and returns an array of signals. */
function analyzeEmail(emailData) {
  var signals = [];

  signals = signals.concat(checkAuthHeaders(emailData.headers));

  var replyToSignal = checkReplyToMismatch(emailData.from, emailData.headers.replyTo);
  if (replyToSignal) signals.push(replyToSignal);

  var spoofSignal = checkDisplayNameSpoof(emailData.from);
  if (spoofSignal) signals.push(spoofSignal);

  signals = signals.concat(analyzeLinks(emailData.body));
  signals = signals.concat(checkUrgencyKeywords(emailData.subject, emailData.plainBody));

  // <form> tags in an email is almost always phishing
  if (/<form[\s>]/i.test(emailData.body)) {
    signals.push({
      label: "HTML form detected in email",
      detail: "Emails containing forms are a common phishing technique",
      weight: 15,
      category: "Content"
    });
  }

  signals = signals.concat(checkAttachments(emailData.attachments));

  return signals;
}

/** Parse Authentication-Results for SPF/DKIM/DMARC pass/fail */
function checkAuthHeaders(headers) {
  var signals = [];
  var authResults = headers.authResults.toLowerCase();

  if (authResults.indexOf("spf=fail") !== -1 || authResults.indexOf("spf=softfail") !== -1) {
    signals.push({
      label: "SPF check failed",
      detail: "The sender's server is not authorized to send for this domain",
      weight: 20,
      category: "Authentication"
    });
  } else if (authResults.indexOf("spf=none") !== -1) {
    signals.push({
      label: "No SPF record",
      detail: "The sender domain has no SPF policy configured",
      weight: 10,
      category: "Authentication"
    });
  }

  if (authResults.indexOf("dkim=fail") !== -1) {
    signals.push({
      label: "DKIM signature failed",
      detail: "The email's digital signature could not be verified",
      weight: 15,
      category: "Authentication"
    });
  }

  if (authResults.indexOf("dmarc=fail") !== -1) {
    signals.push({
      label: "DMARC check failed",
      detail: "The sender domain's DMARC policy was not satisfied",
      weight: 15,
      category: "Authentication"
    });
  }

  return signals;
}

/**
 * Reply-To mismatch check. A lot of phishing emails set Reply-To to a
 * different domain so replies go to the attacker instead of the spoofed sender.
 */
function checkReplyToMismatch(from, replyTo) {
  if (!replyTo || replyTo.trim() === "") return null;

  var fromDomain = extractDomain(from);
  var replyToDomain = extractDomain(replyTo);

  if (fromDomain !== replyToDomain) {
    return {
      label: "Reply-To domain mismatch",
      detail: "From: " + fromDomain + " but Reply-To: " + replyToDomain,
      weight: 15,
      category: "Headers"
    };
  }
  return null;
}

/**
 * Display name spoofing: when someone sets their display name to look like
 * a legit email, e.g. "support@paypal.com <attacker@evil.com>"
 */
function checkDisplayNameSpoof(from) {
  var displayMatch = from.match(/^([^<]+)</);
  if (!displayMatch) return null;

  var displayName = displayMatch[1].trim();
  if (/\S+@\S+\.\S+/.test(displayName)) {
    var actualEmail = extractEmail(from);
    if (displayName.toLowerCase() !== actualEmail) {
      return {
        label: "Display name spoofing",
        detail: "Display name '" + displayName + "' looks like a different email",
        weight: 10,
        category: "Headers"
      };
    }
  }
  return null;
}

/** Extract links from the HTML body and flag sketchy ones */
function analyzeLinks(htmlBody) {
  var signals = [];
  var linkRegex = /href=["'](https?:\/\/[^"']+)["']/gi;
  var match;
  var urls = [];

  while ((match = linkRegex.exec(htmlBody)) !== null) {
    urls.push(match[1]);
  }

  if (urls.length === 0) return signals;

  var shortenedCount = 0;
  var ipBasedCount = 0;

  for (var i = 0; i < urls.length; i++) {
    var url = urls[i];
    try {
      var hostname = url.replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
      if (SHORTENER_DOMAINS.indexOf(hostname) !== -1) {
        shortenedCount++;
      }

      // links that go to raw IP addresses are almost always bad
      if (/^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
        ipBasedCount++;
      }
    } catch (e) {
      // malformed URL, just skip it
    }
  }

  if (shortenedCount > 0) {
    signals.push({
      label: "Shortened URL(s) found",
      detail: shortenedCount + " link(s) use URL shortening services",
      weight: Math.min(shortenedCount * 10, 25),
      category: "Links"
    });
  }

  if (ipBasedCount > 0) {
    signals.push({
      label: "IP-based URL(s) found",
      detail: ipBasedCount + " link(s) point to IP addresses instead of domains",
      weight: Math.min(ipBasedCount * 10, 20),
      category: "Links"
    });
  }

  return signals;
}

/** Look for urgency/phishing phrases */
function checkUrgencyKeywords(subject, plainBody) {
  var signals = [];
  var subjectLower = (subject || "").toLowerCase();
  var bodyLower = (plainBody || "").toLowerCase();

  var subjectHits = [];
  for (var i = 0; i < URGENCY_PHRASES.length; i++) {
    if (subjectLower.indexOf(URGENCY_PHRASES[i]) !== -1) {
      subjectHits.push(URGENCY_PHRASES[i]);
    }
  }
  if (subjectHits.length > 0) {
    signals.push({
      label: "Urgency keywords in subject",
      detail: "Found: " + subjectHits.slice(0, 3).join(", "),
      weight: 10,
      category: "Content"
    });
  }

  // also check body, but skip phrases we already found in the subject
  var bodyHits = [];
  for (var j = 0; j < URGENCY_PHRASES.length; j++) {
    if (bodyLower.indexOf(URGENCY_PHRASES[j]) !== -1 && subjectHits.indexOf(URGENCY_PHRASES[j]) === -1) {
      bodyHits.push(URGENCY_PHRASES[j]);
    }
  }
  if (bodyHits.length >= 2) {
    signals.push({
      label: "Urgency keywords in body",
      detail: "Found: " + bodyHits.slice(0, 3).join(", "),
      weight: 5,
      category: "Content"
    });
  }

  return signals;
}

/** Check attachment extensions - we can't scan contents from Apps Script */
function checkAttachments(attachments) {
  var signals = [];
  if (!attachments || attachments.length === 0) return signals;

  var dangerousNames = [];
  for (var i = 0; i < attachments.length; i++) {
    var name = attachments[i].getName().toLowerCase();
    for (var j = 0; j < DANGEROUS_EXTENSIONS.length; j++) {
      if (name.endsWith(DANGEROUS_EXTENSIONS[j])) {
        dangerousNames.push(attachments[i].getName());
        break;
      }
    }
  }

  if (dangerousNames.length > 0) {
    signals.push({
      label: "Potentially dangerous attachment(s)",
      detail: dangerousNames.join(", "),
      weight: 15,
      category: "Attachments"
    });
  }

  return signals;
}

/** Extract unique URLs from HTML (used by Enrichment.gs for VT lookups) */
function extractUrls(htmlBody) {
  var linkRegex = /href=["'](https?:\/\/[^"']+)["']/gi;
  var match;
  var urls = [];
  var seen = {};

  while ((match = linkRegex.exec(htmlBody)) !== null) {
    var url = match[1];
    if (!seen[url]) {
      urls.push(url);
      seen[url] = true;
    }
  }
  return urls;
}
