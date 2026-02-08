// Code.gs - trigger handlers and entry points

/**
 * Runs when the user opens an email. Analyzes it and shows a score card.
 */
function onGmailMessageOpen(e) {
  // need to set this before accessing the message, otherwise we get permission errors
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);

  var messageId = e.gmail.messageId;
  var message = GmailApp.getMessageById(messageId);

  if (!message) {
    return [buildErrorCard("Could not load this email.")];
  }

  var emailData = {
    messageId: messageId,
    from: message.getFrom(),
    to: message.getTo(),
    cc: message.getCc() || "",
    subject: message.getSubject(),
    date: message.getDate(),
    body: message.getBody(),          // HTML body
    plainBody: message.getPlainBody(), // plain text
    headers: {
      replyTo: message.getHeader("Reply-To") || "",
      returnPath: message.getHeader("Return-Path") || "",
      authResults: message.getHeader("Authentication-Results") || "",
      receivedSpf: message.getHeader("Received-SPF") || "",
      dkim: message.getHeader("DKIM-Signature") || "",
      xMailer: message.getHeader("X-Mailer") || ""
    },
    attachments: message.getAttachments() || []
  };

  var signals = analyzeEmail(emailData);

  // blacklist check
  var senderDomain = extractDomain(emailData.from);
  var senderEmail = extractEmail(emailData.from);
  if (isBlacklisted(senderEmail) || isBlacklisted(senderDomain)) {
    signals.push({
      label: "Sender on your blacklist",
      detail: senderEmail || senderDomain,
      weight: 40,
      category: "Blacklist"
    });
  }

  // VT enrichment - wrapped in try/catch so it doesn't break everything
  // if the API key isn't set or VT is down
  try {
    var enrichmentSignals = enrichEmail(emailData);
    signals = signals.concat(enrichmentSignals);
  } catch (err) {
    Logger.log("Enrichment failed: " + err.message);
  }

  var result = computeScore(signals);
  logScan(messageId, emailData.subject, emailData.from, result.score, result.verdict);

  return [buildResultCard(result.score, result.verdict, result.signals, emailData.from, emailData.subject)];
}

/** Homepage trigger */
function onHomepage(e) {
  return [buildHomepageCard()];
}

/** Opens blacklist settings */
function onSettings(e) {
  var blacklist = getBlacklist();
  return [buildSettingsCard(blacklist)];
}

/** Opens scan history */
function onScanHistory(e) {
  var history = getHistory();
  return [buildHistoryCard(history)];
}

// parse "John Doe <john@example.com>" into just the email
function extractEmail(fromHeader) {
  var match = fromHeader.match(/<([^>]+)>/);
  return match ? match[1].toLowerCase() : fromHeader.toLowerCase().trim();
}

// get domain part from email or from header
function extractDomain(fromHeader) {
  var email = extractEmail(fromHeader);
  var parts = email.split("@");
  return parts.length > 1 ? parts[1] : email;
}
