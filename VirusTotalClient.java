import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class VirusTotalClient {

    private static final String API_KEY = System.getenv("VIRUSTOTAL_API_KEY");
    private static final String ENDPOINT = "https://www.virustotal.com/api/v3/urls/";

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    /**
     * Returns the number of security vendors flagging the URL as malicious, or -1 if skipped/unavailable.
     */
    public int getMaliciousDetections(String urlToCheck) {
        if (API_KEY == null || API_KEY.isBlank()) {
            return -1;
        }

        try {
            String urlId = Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(urlToCheck.getBytes(StandardCharsets.UTF_8));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(ENDPOINT + urlId))
                    .header("x-apikey", API_KEY)
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) return -1;

            // Match "malicious" specifically inside "last_analysis_stats" (ignores community "total_votes")
            Matcher m = Pattern.compile("\"last_analysis_stats\"\\s*:\\s*\\{[^}]*?\"malicious\"\\s*:\\s*(\\d+)")
                    .matcher(response.body());
            if (m.find()) {
                return Integer.parseInt(m.group(1));
            }
            return 0;

        } catch (Exception e) {
            return -1;
        }
    }
}