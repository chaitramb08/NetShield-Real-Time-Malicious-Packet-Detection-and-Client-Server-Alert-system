
package netshield;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;

public class ClientHandler implements Runnable {

    private final Socket socket;
    private final DetectionEngine engine;
    private final EventLogger logger;

    private static final ActivityTracker tracker =
            new ActivityTracker();

    private final MessageValidator validator =
            new MessageValidator();

    public ClientHandler(Socket socket,
                         DetectionEngine engine,
                         EventLogger logger) {

        this.socket = socket;
        this.engine = engine;
        this.logger = logger;
    }

    @Override
    public void run() {

        String remoteClient =
                socket.getRemoteSocketAddress().toString();

        logger.log("CONNECT", remoteClient,
                "Client connected");

        try (
            BufferedReader input = new BufferedReader(
                new InputStreamReader(socket.getInputStream())
            );

            PrintWriter output = new PrintWriter(
                socket.getOutputStream(), true
            )
        ) {

            String message;

            while ((message = input.readLine()) != null) {

                long now = System.currentTimeMillis();

                MessageValidator.Result result =
                        validator.validate(message);

                // Extract client ID only after validation
                String clientKey = remoteClient;

                if (result == MessageValidator.Result.OK) {
                    String[] parts = message.split(";", 3);
                    clientKey = parts[1].substring(7).trim();
                }

                // Track requests using the client ID
                int requestCount =
                        tracker.recordRequest(clientKey, now);

                // Check rate limit BEFORE processing
                if (requestCount > ServerConfig.MAX_REQUESTS) {

                    logger.log("ALERT", clientKey,
                            "Request rate limit exceeded");

                    output.println(
                            "SECURITY ALERT: Request rate exceeded"
                    );

                    continue;
                }

                // Validate packet
                if (result != MessageValidator.Result.OK) {

                    int invalidCount =
                            tracker.recordInvalid(clientKey, now);

                    String reason =
                            "Invalid message: " + result;

                    logger.log("INVALID", clientKey, reason);

                    output.println("ALERT: " + reason);

                    if (invalidCount >
                            ServerConfig.MAX_INVALID_REQUESTS) {

                        logger.log("ALERT", clientKey,
                                "Too many invalid requests");

                        output.println(
                                "SECURITY ALERT: Too many invalid requests"
                        );
                    }

                    continue;
                }

                // Extract payload
                String[] parts = message.split(";", 3);

                String payload =
                        parts[2].substring("PAYLOAD=".length());

                // Detect malicious content
                String detection = engine.detect(payload);

                if (detection != null) {

                    logger.log("ALERT", clientKey, detection);

                    output.println(
                            "SECURITY ALERT: " + detection
                    );

                } else {

                    logger.log("REQUEST", clientKey,
                            "Valid message received");

                    output.println(
                            "SUCCESS: Message received safely"
                    );
                }
            }

        } catch (Exception e) {

            logger.log("ERROR", remoteClient, e.getMessage());

        } finally {

            try {
                socket.close();
            } catch (Exception ignored) {
            }

            logger.log("DISCONNECT", remoteClient,
                    "Client disconnected");
        }
    }
}
