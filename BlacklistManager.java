import java.io.*;

public class BlacklistManager {

    private final SafeBrowsingClient safeBrowsing = new SafeBrowsingClient();

    // Local file check
    public boolean isBlacklisted(String url) {
        try (BufferedReader reader = new BufferedReader(new FileReader("phishing_blacklist.txt"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty() && url.contains(line)) {
                    return true;
                }
            }
        } catch (Exception e) {
            System.out.println("Error reading blacklist!");
        }
        return false;
    }

    // Online Google Safe Browsing check
    public boolean isFlaggedOnline(String url) {
        return safeBrowsing.isSuspiciousOnline(url);
    }
}