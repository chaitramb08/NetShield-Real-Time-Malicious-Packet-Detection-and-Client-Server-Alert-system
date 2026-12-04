
package netshield;

public class MessageValidator {

    public enum Result {
        OK,
        EMPTY,
        OVERSIZED,
        MALFORMED
    }

    public Result validate(String message) {

        // Check for null or empty messages
        if (message == null || message.trim().isEmpty()) {
            return Result.EMPTY;
        }

        // Check maximum message length
        if (message.length() > ServerConfig.MAX_MESSAGE_LENGTH) {
            return Result.OVERSIZED;
        }

        // Split message into three parts
        String[] parts = message.split(";", 3);

        // Check message structure
        if (parts.length != 3
                || !parts[0].startsWith("TYPE=")
                || !parts[1].startsWith("CLIENT=")
                || !parts[2].startsWith("PAYLOAD=")) {
            return Result.MALFORMED;
        }

        // Extract values
        String type = parts[0].substring(5).trim();
        String client = parts[1].substring(7).trim();
        String payload = parts[2].substring(8).trim();

        // Check whether any required value is empty
        if (type.isEmpty() || client.isEmpty() || payload.isEmpty()) {
            return Result.MALFORMED;
        }

        return Result.OK;
    }
}
