import java.util.regex.*;

public class URLAnalyzer {

    // Long URL check
    public boolean isLongURL(String url) {
        return url.length() > 30;
    }

    // Detect IP address
    public boolean hasIPAddress(String url) {

        String regex =
            "((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\\.|$)){4}";

        Pattern pattern = Pattern.compile(regex);

        Matcher matcher = pattern.matcher(url);

        return matcher.find();
    }

    // Suspicious words
    public boolean hasSuspiciousWords(String url) {

        String[] words = {
            "login",
            "verify",
            "bank",
            "secure",
            "update",
            "account"
        };

        for(String word : words) {

            if(url.toLowerCase().contains(word)) {
                return true;
            }
        }

        return false;
    }

    // Special characters
    public boolean hasSpecialCharacters(String url) {

        return url.contains("@") || url.contains("-");
    }
}