function renderResult(data) {
  const badge = document.getElementById("risk-badge");
  const domainEl = document.getElementById("domain");
  const scoreEl = document.getElementById("score");
  const verdictEl = document.getElementById("verdict");
  const reasonsEl = document.getElementById("reasons");

  if (!data || data.offline) {
    badge.textContent = "OFFLINE";
    badge.className = "badge MEDIUM";
    scoreEl.textContent = "--";
    verdictEl.textContent = "ScamShield API unreachable at localhost:8000. Start the backend server.";
    reasonsEl.innerHTML = "";
    return;
  }

  const level = data.risk_level || "LOW";
  badge.textContent = level;
  badge.className = `badge ${level}`;
  domainEl.textContent = data.domain || data.url || "";
  scoreEl.textContent = String(data.risk_score ?? 0);
  verdictEl.textContent = data.verdict || "";
  reasonsEl.innerHTML = "";
  (data.reasons || []).forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonsEl.appendChild(li);
  });
}

async function loadCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  const cached = await chrome.storage.local.get([`tab_${tab.id}`]);
  if (cached[`tab_${tab.id}`]) {
    renderResult(cached[`tab_${tab.id}`]);
  } else if (tab.url) {
    chrome.runtime.sendMessage({ type: "RESCAN_URL", url: tab.url, tabId: tab.id }, renderResult);
  }
}

document.getElementById("rescan-btn")?.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return;
  chrome.runtime.sendMessage({ type: "RESCAN_URL", url: tab.url, tabId: tab.id }, renderResult);
});

loadCurrentTab();

