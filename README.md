[phishguard_project_readme.md](https://github.com/user-attachments/files/36001740/phishguard_project_readme.md)
# 🛡️ PhishGuard — Multi-Layer Phishing & Malicious URL Detector

**PhishGuard** is a real-time cybersecurity tool that detects phishing, malware, and newly registered malicious websites. Built around a modular **Core Java** detection engine, it runs across three interfaces—a **Java Swing Desktop App**, a **Web Application**, and an **Auto-Scanning Chrome/Edge Browser Extension**—powered by heuristic URL analysis and four live threat intelligence APIs.

---

## ✨ Key Features

* **Multi-Layer Detection Engine:** Combines local URL pattern heuristics, an offline flat-file blacklist, and four live threat intelligence databases to compute a weighted risk score (`0–100`).
* **Parallel API Execution:** Queries **Google Safe Browsing (v5)**, **VirusTotal (v3)**, **URLhaus (abuse.ch)**, and **RDAP** simultaneously using Java `CompletableFuture` for fast, non-blocking scans.
* **Three Interfaces, One Backend:**
  * **Desktop Application (`GUI.java`):** Dark-themed Java Swing dashboard with `SwingWorker` background scanning, a color-coded threat meter, and a session scan history table.
  * **Web Application (`index.html` + `PhishGuardServer.java`):** Lightweight HTTP server built with Java's native `com.sun.net.httpserver` serving a responsive web dashboard.
  * **Browser Extension (`extension/`):** Chrome/Edge Manifest V3 extension that automatically scans every tab as you browse, updates the toolbar badge (`SAFE`, `WARN`, `PHISH`), and injects an on-page warning banner for dangerous sites.
* **Safe Navigation Guard:** Displays a direct **Open Website** button only when a URL passes verification (`SAFE WEBSITE`), preventing accidental visits to malicious links.

---

## 🛠️ Project Technology

**Project Technology:** Core Java, Java Swing, HTML/CSS/JavaScript, Chrome Extension (Manifest V3), Java `HttpServer` & `HttpClient`, Multithreading (`CompletableFuture`, `SwingWorker`), and Threat Intelligence APIs (Google Safe Browsing, VirusTotal, URLhaus, and RDAP).

---

## 🔍 How Detection Works

When a URL is scanned, `RiskCalculator` evaluates it across **9 security checks**:

| Layer | Check / Source | What It Detects |
| :--- | :--- | :--- |
| **Heuristics** | URL Length Check | Abnormally long URLs used to obscure deceptive domains |
| **Heuristics** | IP Address Check | Raw IPv4 addresses used in place of legitimate domain names |
| **Heuristics** | Suspicious Keywords | Phishing lure terms (`login`, `verify`, `update`, `bank`, `secure`, etc.) |
| **Heuristics** | Special Characters | Excessive `@`, `-`, or obfuscation symbols in the URL |
| **Local DB** | `phishing_blacklist.txt` | Instant offline matching against known malicious domains |
| **Live API** | **Google Safe Browsing (v5)** | Active phishing and social engineering threats (binary Protobuf parsing) |
| **Live API** | **VirusTotal (v3)** | Malicious verdicts across 70+ antivirus and security engines |
| **Live API** | **URLhaus (abuse.ch)** | Active malware distribution URLs and payloads |
| **Live API** | **RDAP (`rdap.org`)** | Domain registration age (flags newly created domains `< 30` days old) |

### Risk Classification
* **`0 – 39` (`SAFE WEBSITE`):** Low risk; safe to open.
* **`40 – 69` (`SUSPICIOUS WEBSITE`):** Exhibits warning signs (e.g., new domain or heuristic flags); proceed with caution.
* **`70 – 100` (`PHISHING WEBSITE`):** High-confidence threat flagged by threat intelligence or multiple heuristics.

---

## 📂 Project Structure

```text
AIPhishing/
├── Main.java                  # Entry point for the Java Swing Desktop App
├── GUI.java                   # Desktop dashboard UI (SwingWorker, Threat Meter, History)
├── PhishGuardServer.java      # Built-in Java HTTP server & REST API (/api/scan)
├── index.html                 # Web dashboard frontend
├── RiskCalculator.java        # Parallel scan orchestrator, caching, & risk scoring engine
├── URLAnalyzer.java           # Heuristic URL pattern checks
├── BlacklistManager.java      # Local blacklist & Safe Browsing coordinator
├── SafeBrowsingClient.java    # Google Safe Browsing API v5 client (Protobuf)
├── VirusTotalClient.java      # VirusTotal API v3 multi-engine client
├── URLhausClient.java         # abuse.ch URLhaus malware lookup client
├── DomainAgeClient.java       # RDAP domain registration age lookup client
├── phishing_blacklist.txt     # Local database of blacklisted domains
└── extension/                 # Chrome / Edge Manifest V3 Browser Extension
    ├── manifest.json
    ├── background.js          # Auto-scans tabs on load & injects warning banners
    ├── popup.html             # Extension toolbar popup UI
    └── popup.js               # Displays cached scan results & handles manual rescans
```

---

## 🚀 Setup & Installation

### 1. Prerequisites
* **Java Development Kit (JDK) 17 or higher** (uses `java.net.http.HttpClient` and `com.sun.net.httpserver`).
* A Chromium-based browser (**Google Chrome** or **Microsoft Edge**) for the browser extension.

### 2. Configure API Keys (Environment Variables)
PhishGuard reads API keys securely from your OS environment variables so credentials are never hardcoded.

* **RDAP Domain Age** works out of the box with **no API key**.
* **Google Safe Browsing**, **VirusTotal**, and **URLhaus** are optional—if a key is not set, PhishGuard safely skips that check and continues scanning.

**Windows (PowerShell / Command Prompt):**
```powershell
setx SAFE_BROWSING_API_KEY "your_google_safe_browsing_key"
setx VIRUSTOTAL_API_KEY "your_virustotal_api_key"
setx URLHAUS_AUTH_KEY "your_urlhaus_auth_key"
```

**macOS / Linux:**
```bash
export SAFE_BROWSING_API_KEY="your_google_safe_browsing_key"
export VIRUSTOTAL_API_KEY="your_virustotal_api_key"
export URLHAUS_AUTH_KEY="your_urlhaus_auth_key"
```
*(Restart your terminal or IDE after setting environment variables.)*

---

## 💻 How to Run

### Option A: Desktop Application (Java Swing)
```bash
javac *.java
java Main
```

### Option B: Website & REST API
1. Start the Java server:
   ```bash
   javac *.java
   java PhishGuardServer
   ```
2. Open **`http://localhost:8080`** in your browser.

### Option C: Chrome / Edge Browser Extension
1. Ensure `PhishGuardServer` is running on `http://localhost:8080`.
2. Open **`chrome://extensions`** (or **`edge://extensions`**).
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the `extension/` folder.
5. Pin **PhishGuard** to your toolbar—every website you visit will now be scanned automatically.

---

## ⚠️ Disclaimer
This tool is developed for educational and cybersecurity awareness purposes. Always exercise caution when handling suspicious links, and never open unverified phishing URLs outside of an isolated environment.
