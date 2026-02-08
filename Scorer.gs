// Scorer.gs - sums up signal weights into a final score + verdict

function computeScore(signals) {
  // sort so the highest-risk signals show up first in the UI
  signals.sort(function(a, b) { return b.weight - a.weight; });

  var total = 0;
  for (var i = 0; i < signals.length; i++) {
    total += signals[i].weight;
  }

  var score = Math.min(total, 100);

  var verdict;
  if (score >= 60) {
    verdict = "Malicious";
  } else if (score >= 30) {
    verdict = "Suspicious";
  } else {
    verdict = "Safe";
  }

  return {
    score: score,
    verdict: verdict,
    signals: signals
  };
}
