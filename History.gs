// History.gs - keeps the last 50 scans in UserProperties

var HISTORY_KEY = "scanHistory";
var MAX_HISTORY = 50;

function logScan(messageId, subject, sender, score, verdict) {
  var history = getHistory();

  history.unshift({
    messageId: messageId,
    subject: (subject || "(no subject)").substring(0, 80),
    sender: sender,
    score: score,
    verdict: verdict,
    timestamp: new Date().toISOString()
  });

  if (history.length > MAX_HISTORY) {
    history = history.slice(0, MAX_HISTORY);
  }

  PropertiesService.getUserProperties().setProperty(HISTORY_KEY, JSON.stringify(history));
}

function getHistory() {
  var raw = PropertiesService.getUserProperties().getProperty(HISTORY_KEY);
  return raw ? JSON.parse(raw) : [];
}

function clearHistory() {
  PropertiesService.getUserProperties().deleteProperty(HISTORY_KEY);
}

function handleClearHistory(e) {
  clearHistory();
  var card = buildHistoryCard([]);
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(card))
    .build();
}
