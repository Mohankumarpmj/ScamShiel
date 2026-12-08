const DEFAULT_API_BASE = "http://127.0.0.1:8000";

async function getApiBase() {
  const stored = await chrome.storage.local.get(["scamshieldApiBase"]);
  return (stored.scamshieldApiBase || DEFAULT_API_BASE).replace(/\/$/, "");
}

async function checkUrlWithApi(url) {
  if (!url || !url.startsWith("http")) return null;
  try {
    const apiBase = await getApiBase();
    const endpoint = `${apiBase}/api/v1/extension/check?url=${encodeURIComponent(url)}`;
    const response = await fetch(endpoint);
    if (!response.ok) return null;
    return await response.json();
  } catch (err) {
    return { offline: true, error: String(err) };
  }
}

function updateBadge(tabId, result) {
  if (!result || result.offline) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  const score = result.risk_score ?? 0;
  let color = "#10b981";
  let text = `${score}`;
  if (result.risk_level === "CRITICAL") color = "#ef4444";
  else if (result.risk_level === "HIGH") color = "#f97316";
  else if (result.risk_level === "MEDIUM") color = "#eab308";

  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text });
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url) return;
  const result = await checkUrlWithApi(tab.url);
  if (!result) return;

  await chrome.storage.local.set({ [`tab_${tabId}`]: result });
  updateBadge(tabId, result);

  if (result.should_warn) {
    try {
      await chrome.tabs.sendMessage(tabId, {
        type: "SCAMSHIELD_WARNING",
        payload: result
      });
    } catch {
      // Content script might not be active on special pages
    }
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "RESCAN_URL") {
    checkUrlWithApi(message.url).then(async (result) => {
      if (message.tabId && result) {
        await chrome.storage.local.set({ [`tab_${message.tabId}`]: result });
        updateBadge(message.tabId, result);
      }
      sendResponse(result);
    });
    return true;
  }
});

