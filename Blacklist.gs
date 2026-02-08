// Blacklist.gs - per-user blacklist stored in UserProperties
// blacklisted senders get +40 to their risk score

var BLACKLIST_KEY = "blacklist";

function getBlacklist() {
  var props = PropertiesService.getUserProperties();
  var raw = props.getProperty(BLACKLIST_KEY);
  return raw ? JSON.parse(raw) : [];
}

function addToBlacklist(entry) {
  entry = entry.toLowerCase().trim();
  if (!entry) return;

  var list = getBlacklist();
  if (list.indexOf(entry) === -1) {
    list.push(entry);
    PropertiesService.getUserProperties().setProperty(BLACKLIST_KEY, JSON.stringify(list));
  }
}

function removeFromBlacklist(entry) {
  entry = entry.toLowerCase().trim();
  var list = getBlacklist();
  var index = list.indexOf(entry);
  if (index !== -1) {
    list.splice(index, 1);
    PropertiesService.getUserProperties().setProperty(BLACKLIST_KEY, JSON.stringify(list));
  }
}

function isBlacklisted(value) {
  if (!value) return false;
  var list = getBlacklist();
  return list.indexOf(value.toLowerCase().trim()) !== -1;
}

// card action handlers
function handleAddToBlacklist(e) {
  var entry = e.formInput.blacklist_entry;
  if (entry && entry.trim()) {
    addToBlacklist(entry);
  }
  var blacklist = getBlacklist();
  var card = buildSettingsCard(blacklist);
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(card))
    .build();
}

function handleRemoveFromBlacklist(e) {
  var entry = e.parameters.entry;
  removeFromBlacklist(entry);

  var blacklist = getBlacklist();
  var card = buildSettingsCard(blacklist);
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(card))
    .build();
}
