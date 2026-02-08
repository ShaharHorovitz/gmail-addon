// Cards.gs - builds all the sidebar cards using CardService

/** The main result card that shows after analyzing an email */
function buildResultCard(score, verdict, signals, sender, subject) {
  var card = CardService.newCardBuilder();

  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Score: " + score + "/100")
      .setSubtitle(verdict)
      .setImageUrl(getVerdictIcon(verdict))
      .setImageStyle(CardService.ImageStyle.CIRCLE)
  );

  var infoSection = CardService.newCardSection()
    .setHeader("Email Details");
  infoSection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel("From")
      .setText(sender || "Unknown")
      .setWrapText(true)
  );
  infoSection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel("Subject")
      .setText(subject || "(no subject)")
      .setWrapText(true)
  );
  card.addSection(infoSection);

  var scoreSection = CardService.newCardSection()
    .setHeader("Risk Level");
  scoreSection.addWidget(
    CardService.newDecoratedText()
      .setText(buildScoreBar(score))
      .setWrapText(false)
  );
  scoreSection.addWidget(
    CardService.newTextParagraph()
      .setText(getVerdictDescription(verdict))
  );
  card.addSection(scoreSection);

  if (signals.length > 0) {
    var signalsSection = CardService.newCardSection()
      .setHeader("Analysis Details (" + signals.length + " signal" + (signals.length !== 1 ? "s" : "") + ")")
      .setCollapsible(true)
      .setNumUncollapsibleWidgets(3);

    for (var i = 0; i < signals.length; i++) {
      var s = signals[i];
      signalsSection.addWidget(
        CardService.newDecoratedText()
          .setTopLabel(s.category + " (+" + s.weight + " pts)")
          .setText("<b>" + s.label + "</b>")
          .setBottomLabel(s.detail || "")
          .setWrapText(true)
      );
    }
    card.addSection(signalsSection);
  } else {
    var noSignalsSection = CardService.newCardSection();
    noSignalsSection.addWidget(
      CardService.newTextParagraph()
        .setText("No suspicious signals detected.")
    );
    card.addSection(noSignalsSection);
  }

  var actionsSection = CardService.newCardSection()
    .setHeader("Actions");

  var senderDomain = extractDomain(sender || "");
  actionsSection.addWidget(
    CardService.newTextButton()
      .setText("Add sender domain to blacklist")
      .setOnClickAction(
        CardService.newAction()
          .setFunctionName("handleQuickBlacklist")
          .setParameters({ domain: senderDomain })
      )
  );
  card.addSection(actionsSection);

  return card.build();
}

/** Homepage - shown when no email is selected */
function buildHomepageCard() {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Email Threat Scorer")
      .setImageUrl("https://www.gstatic.com/images/icons/material/system/1x/security_black_24dp.png")
  );

  var section = CardService.newCardSection();
  section.addWidget(
    CardService.newTextParagraph()
      .setText("Open an email to scan it for potential threats.<br><br>" +
               "The add-on will analyze the email's headers, content, links, " +
               "and attachments, and check them against VirusTotal.<br><br>" +
               "Use the <b>Settings</b> menu to manage your personal blacklist, " +
               "or <b>Scan History</b> to see previous results.")
  );
  card.addSection(section);

  return card.build();
}

/** Blacklist management card */
function buildSettingsCard(blacklist) {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Settings")
      .setSubtitle("Manage your blacklist")
  );

  var addSection = CardService.newCardSection()
    .setHeader("Add to Blacklist");
  addSection.addWidget(
    CardService.newTextInput()
      .setFieldName("blacklist_entry")
      .setTitle("Domain or email address")
      .setHint("e.g. scam-domain.com or phisher@evil.com")
  );
  addSection.addWidget(
    CardService.newTextButton()
      .setText("Add")
      .setOnClickAction(
        CardService.newAction()
          .setFunctionName("handleAddToBlacklist")
      )
  );
  card.addSection(addSection);

  var listSection = CardService.newCardSection()
    .setHeader("Current Blacklist (" + blacklist.length + ")");

  if (blacklist.length === 0) {
    listSection.addWidget(
      CardService.newTextParagraph()
        .setText("Your blacklist is empty. Emails from blacklisted domains " +
                 "will automatically receive a high risk score.")
    );
  } else {
    for (var i = 0; i < blacklist.length; i++) {
      listSection.addWidget(
        CardService.newDecoratedText()
          .setText(blacklist[i])
          .setButton(
            CardService.newImageButton()
              .setIconUrl("https://www.gstatic.com/images/icons/material/system/1x/close_black_24dp.png")
              .setOnClickAction(
                CardService.newAction()
                  .setFunctionName("handleRemoveFromBlacklist")
                  .setParameters({ entry: blacklist[i] })
              )
          )
      );
    }
  }
  card.addSection(listSection);

  return card.build();
}

function buildHistoryCard(history) {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Scan History")
      .setSubtitle(history.length + " scan" + (history.length !== 1 ? "s" : ""))
  );

  if (history.length === 0) {
    var emptySection = CardService.newCardSection();
    emptySection.addWidget(
      CardService.newTextParagraph()
        .setText("No scans recorded yet. Open an email to scan it.")
    );
    card.addSection(emptySection);
    return card.build();
  }

  var section = CardService.newCardSection()
    .setCollapsible(true)
    .setNumUncollapsibleWidgets(5);

  for (var i = 0; i < history.length; i++) {
    var entry = history[i];
    var dateStr = entry.timestamp.substring(0, 10); // YYYY-MM-DD
    var icon = getVerdictEmoji(entry.verdict);

    section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel(dateStr + " — Score: " + entry.score + " " + icon)
        .setText("<b>" + (entry.subject || "(no subject)") + "</b>")
        .setBottomLabel(entry.sender)
        .setWrapText(true)
    );
  }
  card.addSection(section);

  var actionsSection = CardService.newCardSection();
  actionsSection.addWidget(
    CardService.newTextButton()
      .setText("Clear History")
      .setOnClickAction(
        CardService.newAction()
          .setFunctionName("handleClearHistory")
      )
  );
  card.addSection(actionsSection);

  return card.build();
}

function buildErrorCard(message) {
  var card = CardService.newCardBuilder();
  card.setHeader(
    CardService.newCardHeader()
      .setTitle("Error")
  );
  var section = CardService.newCardSection();
  section.addWidget(
    CardService.newTextParagraph()
      .setText(message)
  );
  card.addSection(section);
  return card.build();
}

function handleQuickBlacklist(e) {
  var domain = e.parameters.domain;
  addToBlacklist(domain);

  return CardService.newActionResponseBuilder()
    .setNotification(
      CardService.newNotification()
        .setText("Added " + domain + " to your blacklist")
    )
    .build();
}

function getVerdictIcon(verdict) {
  if (verdict === "Malicious") {
    return "https://www.gstatic.com/images/icons/material/system/1x/error_red_24dp.png";
  } else if (verdict === "Suspicious") {
    return "https://www.gstatic.com/images/icons/material/system/1x/warning_amber_24dp.png";
  }
  return "https://www.gstatic.com/images/icons/material/system/1x/check_circle_green_24dp.png";
}

function getVerdictEmoji(verdict) {
  if (verdict === "Malicious") return "[!]";
  if (verdict === "Suspicious") return "[?]";
  return "[OK]";
}

function getVerdictDescription(verdict) {
  if (verdict === "Malicious") {
    return "This email shows strong indicators of being malicious. " +
           "Do not click any links or download attachments.";
  } else if (verdict === "Suspicious") {
    return "This email has some suspicious characteristics. " +
           "Verify the sender before taking any action.";
  }
  return "No significant threats detected in this email.";
}

// unicode block chars to make a simple progress bar
function buildScoreBar(score) {
  var filled = Math.round(score / 5);
  var empty = 20 - filled;
  var bar = "";
  for (var i = 0; i < filled; i++) bar += "\u2588"; // filled block
  for (var i = 0; i < empty; i++) bar += "\u2591";  // light block
  return bar + " " + score + "%";
}
