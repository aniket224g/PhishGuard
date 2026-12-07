import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;

public class PhishGuardServer {

    private static final int PORT = 8080;
    private static final RiskCalculator calculator = new RiskCalculator();

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);

        server.createContext("/", PhishGuardServer::handleWebsite);
        server.createContext("/api/scan", PhishGuardServer::handleScan);

        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();

        System.out.println("PhishGuard Server running at http://localhost:" + PORT);
        System.out.println("Press Ctrl+C to stop.");
    }

    // Serves index.html at http://localhost:8080
    private static void handleWebsite(HttpExchange exchange) throws IOException {
        Path htmlPath = Path.of("index.html");
        if (!Files.exists(htmlPath)) {
            sendResponse(exchange, 404, "text/plain", "index.html not found in project folder.");
            return;
        }
        String html = Files.readString(htmlPath, StandardCharsets.UTF_8);
        sendResponse(exchange, 200, "text/html; charset=UTF-8", html);
    }

    // Handles GET /api/scan?url=...
    private static void handleScan(HttpExchange exchange) throws IOException {
        // Allow Chrome Extension & browser requests (CORS)
        exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().add("Access-Control-Allow-Methods", "GET, OPTIONS");

        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }

        String targetUrl = extractUrlParam(exchange.getRequestURI().getRawQuery());
        if (targetUrl == null || targetUrl.isBlank()) {
            sendResponse(exchange, 400, "application/json", "{\"error\":\"Missing url parameter\"}");
            return;
        }

        int rawScore = calculator.calculateRisk(targetUrl);
        int score = Math.min(rawScore, 100);
        String result = calculator.getResult(score);
        String report = calculator.generateReport(targetUrl);

        String json = "{"
                + "\"url\":\"" + escapeJson(targetUrl) + "\","
                + "\"score\":" + score + ","
                + "\"result\":\"" + escapeJson(result) + "\","
                + "\"report\":\"" + escapeJson(report) + "\""
                + "}";

        sendResponse(exchange, 200, "application/json; charset=UTF-8", json);
    }

    private static String extractUrlParam(String rawQuery) {
        if (rawQuery == null) return null;
        for (String param : rawQuery.split("&")) {
            if (param.startsWith("url=")) {
                return URLDecoder.decode(param.substring(4), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static String escapeJson(String text) {
        return text.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "")
                .replace("\t", "\\t");
    }

    private static void sendResponse(HttpExchange exchange, int status, String contentType, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}