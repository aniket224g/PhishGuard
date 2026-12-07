import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class DomainAgeClient {

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    /**
     * Returns the domain's age in days, or -1 if unavailable.
     */
    public long getDomainAgeInDays(String urlToCheck) {
        try {
            String domain = extractRootDomain(urlToCheck);
            if (domain == null || domain.isBlank()) return -1;

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://rdap.org/domain/" + domain))
                    .header("Accept", "application/rdap+json")
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) return -1;

            String body = response.body();
            Pattern p1 = Pattern.compile("\"eventAction\"\\s*:\\s*\"registration\"[^}]*?\"eventDate\"\\s*:\\s*\"([^\"]+)\"");
            Pattern p2 = Pattern.compile("\"eventDate\"\\s*:\\s*\"([^\"]+)\"[^}]*?\"eventAction\"\\s*:\\s*\"registration\"");

            Matcher m = p1.matcher(body);
            if (!m.find()) {
                m = p2.matcher(body);
                if (!m.find()) return -1;
            }

            Instant registered = OffsetDateTime.parse(m.group(1)).toInstant();
            return ChronoUnit.DAYS.between(registered, Instant.now());

        } catch (Exception e) {
            return -1;
        }
    }

    private String extractRootDomain(String rawUrl) {
        try {
            String clean = (rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))
                    ? rawUrl : "https://" + rawUrl;
            String host = URI.create(clean).getHost();
            if (host == null) return null;

            host = host.toLowerCase();
            if (host.startsWith("www.")) host = host.substring(4);

            // Skip raw IP addresses
            if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) return null;

            String[] parts = host.split("\\.");
            if (parts.length > 2) {
                String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
                if (lastTwo.matches("(co|com|org|net|gov|edu|ac)\\.[a-z]{2}") && parts.length >= 3) {
                    return parts[parts.length - 3] + "." + lastTwo;
                }
                return lastTwo;
            }
            return host;
        } catch (Exception e) {
            return null;
        }
    }
}