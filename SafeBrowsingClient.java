import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

public class SafeBrowsingClient {

    private static final String API_KEY = System.getenv("SAFE_BROWSING_API_KEY");
    private static final String ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search";

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    public boolean isSuspiciousOnline(String urlToCheck) {
        if (API_KEY == null || API_KEY.isBlank()) {
            System.out.println("Warning: SAFE_BROWSING_API_KEY is not set.");
            return false;
        }

        try {
            String encodedUrl = URLEncoder.encode(urlToCheck, StandardCharsets.UTF_8);
            String fullUrl = ENDPOINT + "?key=" + API_KEY + "&urls=" + encodedUrl;

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(fullUrl))
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());

            if (response.statusCode() != 200) {
                System.out.println("Safe Browsing API error: " + response.statusCode());
                return false;
            }

            byte[] body = response.body();
            // In Safe Browsing v5 Protobuf, field 1 (threats) starts with tag byte 0x0A.
            // Safe URLs omit field 1 and only return field 2 (cacheDuration, tag 0x12).
            return body.length > 0 && body[0] == 0x0A;

        } catch (Exception e) {
            System.out.println("Online database check failed: " + e.getMessage());
            return false;
        }
    }
}