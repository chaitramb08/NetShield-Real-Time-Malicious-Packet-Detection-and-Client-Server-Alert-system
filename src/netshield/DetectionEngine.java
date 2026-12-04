
package netshield;

public class DetectionEngine {

    public String detect(String message) {

        if (message == null) {
            return "Invalid message";
        }

        String lower = message.toLowerCase();

        String[] suspiciousKeywords = {
            "malware",
            "virus",
            "attack",
            "hack",
            "exploit",
            "unauthorized"
        };

        for (String keyword : suspiciousKeywords) {

            if (lower.contains(keyword)) {
                return "Suspicious keyword detected: " + keyword;
            }
        }

        return null;
    }
}
