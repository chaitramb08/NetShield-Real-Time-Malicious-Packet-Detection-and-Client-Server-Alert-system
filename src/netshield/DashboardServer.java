
package netshield;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class DashboardServer {

    private static final Path LOG_FILE =
            Path.of("logs", "netshield.log");

    public static void main(String[] args) throws IOException {

        HttpServer server = HttpServer.create(
                new InetSocketAddress(8080), 0);

        server.createContext("/api/events",
                DashboardServer::handleEvents);

        server.start();

        System.out.println(
                "NetShield Dashboard API running at http://localhost:8080/api/events");
    }

    private static void handleEvents(HttpExchange exchange)
            throws IOException {

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Origin", "*");

        exchange.getResponseHeaders().set(
                "Content-Type", "application/json; charset=UTF-8");

        if (!exchange.getRequestMethod().equals("GET")) {
            exchange.sendResponseHeaders(405, -1);
            exchange.close();
            return;
        }

        List<String> events = new ArrayList<>();

        int requests = 0;
        int alerts = 0;
        int invalid = 0;

        if (Files.exists(LOG_FILE)) {

            List<String> lines = Files.readAllLines(LOG_FILE);

            for (String line : lines) {

                String[] parts = line.split("\\s*\\|\\s*", 4);

                if (parts.length < 4) {
                    continue;
                }

                String time = parts[0];
                String type = parts[1].trim();
                String details = parts[3];

                if (type.equals("REQUEST")) {
                    requests++;
                }

                if (type.equals("ALERT")) {
                    alerts++;
                }

                if (type.equals("INVALID")) {
                    invalid++;
                }

                if (type.equals("REQUEST")
                        || type.equals("ALERT")
                        || type.equals("INVALID")) {

                    events.add(
                            "{\"time\":\"" + escape(time)
                            + "\",\"type\":\"" + escape(type)
                            + "\",\"details\":\"" + escape(details)
                            + "\"}"
                    );
                }
            }
        }

        String json =
                "{\"totalRequests\":" + requests
                + ",\"totalAlerts\":" + alerts
                + ",\"invalidMessages\":" + invalid
                + ",\"events\":[" + String.join(",", events) + "]}";

        byte[] response =
                json.getBytes(StandardCharsets.UTF_8);

        exchange.sendResponseHeaders(200, response.length);

        exchange.getResponseBody().write(response);
        exchange.close();
    }

    private static String escape(String value) {

        return value.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }
}
