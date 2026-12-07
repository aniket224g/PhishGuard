import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

public class URLhausClient {

    private static final String AUTH_KEY = System.getenv("URLHAUS_AUTH_KEY");
    private static final String ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/";

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    /**
     * Returns true if URLhaus flags the URL as a malware distribution link.
     */
    public boolean isMalwareUrl(String urlToCheck) {
        if (AUTH_KEY == null || AUTH_KEY.isBlank()) {
            return false;
        }

        try {
            String formBody = "url=" + URLEncoder.encode(urlToCheck, StandardCharsets.UTF_8);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(ENDPOINT))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Auth-Key", AUTH_KEY)
                    .timeout(Duration.ofSeconds(10))
                    .POST(HttpRequest.BodyPublishers.ofString(formBody))
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) return false;

            String body = response.body();
            return body.contains("\"query_status\": \"ok\"") || body.contains("\"query_status\":\"ok\"");

        } catch (Exception e) {
            return false;
        }
    }
}