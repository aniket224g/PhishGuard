const lastScanned = {};

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading") {
    delete lastScanned[tabId];
  }

  if (changeInfo.status === "complete" && tab.url) {
    if (!tab.url.startsWith("http://") && !tab.url.startsWith("https://")) {
      chrome.action.setBadgeText({ tabId, text: "" });
      return;
    }

    if (lastScanned[tabId] === tab.url) return;
    lastScanned[tabId] = tab.url;

    autoScanTab(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  delete lastScanned[tabId];
  chrome.storage.local.remove(`tab_${tabId}`);
});

async function autoScanTab(tabId, url) {
  chrome.action.setBadgeText({ tabId, text: "..." });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#eab308" });

  try {
    const res = await fetch(`http://localhost:8080/api/scan?url=${encodeURIComponent(url)}`);
    const data = await res.json();

    await chrome.storage.local.set({ [`tab_${tabId}`]: data });

    if (data.score >= 70) {
      chrome.action.setBadgeText({ tabId, text: "PHISH" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
    } else if (data.score >= 40) {
      chrome.action.setBadgeText({ tabId, text: "WARN" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#f97316" });
    } else {
      chrome.action.setBadgeText({ tabId, text: "SAFE" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#22c55e" });
    }

    // Automatically inject a warning banner on the page if suspicious or phishing
    if (data.score >= 40) {
      chrome.scripting.executeScript({
        target: { tabId },
        func: injectWarningBanner,
        args: [data.result, data.score]
      }).catch(() => {});
    }
  } catch (err) {
    chrome.action.setBadgeText({ tabId, text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" });
  }
}

function injectWarningBanner(result, score) {
  const existing = document.getElementById("phishguard-auto-banner");
  if (existing) existing.remove();

  const banner = document.createElement("div");
  banner.id = "phishguard-auto-banner";
  banner.style.cssText =
    "position:fixed;top:0;left:0;width:100%;z-index:2147483647;" +
    "background:#dc2626;color:#ffffff;font-family:Arial,sans-serif;" +
    "font-size:15px;font-weight:bold;padding:12px 20px;text-align:center;" +
    "box-shadow:0 4px 12px rgba(0,0,0,0.4);";

  banner.innerHTML =
    `⚠️ PhishGuard Alert: This site is flagged as <u>${result}</u> (Risk Score: ${score}/100) ` +
    `<button id="pg-close-btn" style="margin-left:16px;padding:4px 10px;border:none;border-radius:4px;background:#fff;color:#dc2626;font-weight:bold;cursor:pointer;">Dismiss</button>`;

  document.body.prepend(banner);
  document.getElementById("pg-close-btn").onclick = () => banner.remove();
}