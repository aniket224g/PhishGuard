import java.util.concurrent.CompletableFuture;

public class RiskCalculator {

    private final URLAnalyzer analyzer = new URLAnalyzer();
    private final BlacklistManager blacklist = new BlacklistManager();
    private final DomainAgeClient domainAgeClient = new DomainAgeClient();
    private final VirusTotalClient virusTotalClient = new VirusTotalClient();
    private final URLhausClient urlhausClient = new URLhausClient();

    // Cache last scan so calculateRisk() and generateReport() reuse the same API results
    private String cachedUrl = "";
    private ScanData cachedData = null;

    private static class ScanData {
        boolean longUrl;
        boolean hasIp;
        boolean suspiciousWords;
        boolean specialChars;
        boolean localBlacklist;
        boolean safeBrowsingFlagged;
        long domainAgeDays;
        int virusTotalDetections;
        boolean urlhausFlagged;
        int score;
    }

    private synchronized ScanData analyzeAll(String url) {
        if (url.equals(cachedUrl) && cachedData != null) {
            return cachedData;
        }

        // Run all 4 online API checks in parallel
        CompletableFuture<Boolean> sbFuture =
                CompletableFuture.supplyAsync(() -> blacklist.isFlaggedOnline(url));
        CompletableFuture<Long> ageFuture =
                CompletableFuture.supplyAsync(() -> domainAgeClient.getDomainAgeInDays(url));
        CompletableFuture<Integer> vtFuture =
                CompletableFuture.supplyAsync(() -> virusTotalClient.getMaliciousDetections(url));
        CompletableFuture<Boolean> uhFuture =
                CompletableFuture.supplyAsync(() -> urlhausClient.isMalwareUrl(url));

        ScanData data = new ScanData();
        data.longUrl = analyzer.isLongURL(url);
        data.hasIp = analyzer.hasIPAddress(url);
        data.suspiciousWords = analyzer.hasSuspiciousWords(url);
        data.specialChars = analyzer.hasSpecialCharacters(url);
        data.localBlacklist = blacklist.isBlacklisted(url);

        data.safeBrowsingFlagged = sbFuture.join();
        data.domainAgeDays = ageFuture.join();
        data.virusTotalDetections = vtFuture.join();
        data.urlhausFlagged = uhFuture.join();

        int score = 0;
        if (data.longUrl) score += 20;
        if (data.hasIp) score += 30;
        if (data.suspiciousWords) score += 25;
        if (data.specialChars) score += 15;
        if (data.localBlacklist) score += 50;
        if (data.safeBrowsingFlagged) score += 70;
        if (data.urlhausFlagged) score += 70;

        if (data.virusTotalDetections >= 2) {
            score += 60;
        } else if (data.virusTotalDetections == 1) {
            score += 30;
        }

        if (data.domainAgeDays >= 0 && data.domainAgeDays < 30) {
            score += 35; // Newly registered domain (< 30 days)
        } else if (data.domainAgeDays >= 30 && data.domainAgeDays < 90) {
            score += 15;
        }

        data.score = score;
        cachedUrl = url;
        cachedData = data;
        return data;
    }

    public int calculateRisk(String url) {
        return analyzeAll(url).score;
    }

    public String getResult(int score) {
        if (score >= 70)
            return "PHISHING WEBSITE";
        else if (score >= 40)
            return "SUSPICIOUS WEBSITE";
        else
            return "SAFE WEBSITE";
    }

    public String generateReport(String url) {
        ScanData d = analyzeAll(url);
        StringBuilder report = new StringBuilder();

        report.append("Detailed Security Analysis\n");
        report.append("---------------------------------\n");
        report.append("Long URL Check           : ").append(d.longUrl ? "FAIL" : "PASS").append("\n");
        report.append("IP Address Check         : ").append(d.hasIp ? "FAIL" : "PASS").append("\n");
        report.append("Suspicious Keyword Check : ").append(d.suspiciousWords ? "FAIL" : "PASS").append("\n");
        report.append("Special Character Check  : ").append(d.specialChars ? "FAIL" : "PASS").append("\n");
        report.append("Local Blacklist Check    : ").append(d.localBlacklist ? "FAIL" : "PASS").append("\n");
        report.append("Google Safe Browsing API : ").append(d.safeBrowsingFlagged ? "FAIL (THREAT)" : "PASS").append("\n");

        if (d.domainAgeDays >= 0) {
            String ageStatus = d.domainAgeDays < 30 ? "FAIL (" + d.domainAgeDays + " days old)"
                    : "PASS (" + d.domainAgeDays + " days old)";
            report.append("Domain Age (RDAP API)    : ").append(ageStatus).append("\n");
        } else {
            report.append("Domain Age (RDAP API)    : N/A\n");
        }

        if (d.virusTotalDetections >= 0) {
            String vtStatus = d.virusTotalDetections > 0
                    ? "FAIL (" + d.virusTotalDetections + " engines)" : "PASS (0 detections)";
            report.append("VirusTotal Multi-Engine  : ").append(vtStatus).append("\n");
        } else {
            report.append("VirusTotal Multi-Engine  : SKIPPED (No Key)\n");
        }

        boolean hasUhKey = System.getenv("URLHAUS_AUTH_KEY") != null && !System.getenv("URLHAUS_AUTH_KEY").isBlank();
        if (hasUhKey) {
            report.append("URLhaus Malware DB       : ").append(d.urlhausFlagged ? "FAIL (MALWARE)" : "PASS").append("\n");
        } else {
            report.append("URLhaus Malware DB       : SKIPPED (No Key)\n");
        }

        return report.toString();
    }
}