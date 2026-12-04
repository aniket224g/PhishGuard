public class RiskCalculator {

    URLAnalyzer analyzer = new URLAnalyzer();
    BlacklistManager blacklist = new BlacklistManager();

    // Calculate Risk Score
    public int calculateRisk(String url) {

        int score = 0;

        if (analyzer.isLongURL(url))
            score += 20;

        if (analyzer.hasIPAddress(url))
            score += 30;

        if (analyzer.hasSuspiciousWords(url))
            score += 25;

        if (analyzer.hasSpecialCharacters(url))
            score += 15;

        if (blacklist.isBlacklisted(url))
            score += 50;

        if (blacklist.isFlaggedOnline(url))
            score += 70;

        return score;
    }

    // Get Final Result
    public String getResult(int score) {

        if (score >= 70)
            return "PHISHING WEBSITE";
        else if (score >= 40)
            return "SUSPICIOUS WEBSITE";
        else
            return "SAFE WEBSITE";
    }

    // Generate Detailed Report
    public String generateReport(String url) {

        StringBuilder report = new StringBuilder();

        report.append("Detailed Security Analysis\n");
        report.append("---------------------------------\n");

        report.append("Long URL Check : ")
              .append(analyzer.isLongURL(url) ? "FAIL" : "PASS")
              .append("\n");

        report.append("IP Address Check : ")
              .append(analyzer.hasIPAddress(url) ? "FAIL" : "PASS")
              .append("\n");

        report.append("Suspicious Keyword Check : ")
              .append(analyzer.hasSuspiciousWords(url) ? "FAIL" : "PASS")
              .append("\n");

        report.append("Special Character Check : ")
              .append(analyzer.hasSpecialCharacters(url) ? "FAIL" : "PASS")
              .append("\n");

        report.append("Local Blacklist Check : ")
              .append(blacklist.isBlacklisted(url) ? "FAIL" : "PASS")
              .append("\n");

        report.append("Online Threat DB Check : ")
              .append(blacklist.isFlaggedOnline(url) ? "FAIL" : "PASS")
              .append("\n");

        return report.toString();
    }
}