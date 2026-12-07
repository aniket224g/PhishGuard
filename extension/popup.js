const urlEl = document.getElementById("currentUrl");
const barEl = document.getElementById("bar");
const statusEl = document.getElementById("status");
const reportEl = document.getElementById("report");
const rescanBtn = document.getElementById("rescanBtn");

function renderResult(data) {
  let color = "#22c55e";
  if (data.score >= 70) color = "#ef4444";
  else if (data.score >= 40) color = "#f97316";

  barEl.style.width = data.score + "%";
  barEl.style.background = color;
  statusEl.style.color = color;
  statusEl.textContent = `${data.result} (${data.score}/100)`;
  reportEl.textContent = data.report;
}

async function scanActiveTab(forceFresh = false) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab?.url || "";
  urlEl.textContent = url;

  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    statusEl.style.color = "#94a3b8";
    statusEl.textContent = "Not a Web Page";
    reportEl.textContent = "Open a website (http:// or https://) to scan it.";
    return;
  }

  // Use cached auto-scan result if available and not forcing a rescan
  if (!forceFresh) {
    const key = `tab_${tab.id}`;
    const stored = await chrome.storage.local.get(key);
    if (stored[key] && stored[key].url === url) {
      renderResult(stored[key]);
      return;
    }
  }

  statusEl.style.color = "#facc15";
  statusEl.textContent = "Scanning...";
  reportEl.textContent = "Checking URL against PhishGuard...";

  try {
    const res = await fetch(`http://localhost:8080/api/scan?url=${encodeURIComponent(url)}`);
    const data = await res.json();
    await chrome.storage.local.set({ [`tab_${tab.id}`]: data });
    renderResult(data);
  } catch (err) {
    statusEl.style.color = "#ef4444";
    statusEl.textContent = "Server Offline";
    reportEl.textContent = "Start PhishGuardServer.java in VS Code first.";
  }
}

rescanBtn.addEventListener("click", () => scanActiveTab(true));
scanActiveTab(false);