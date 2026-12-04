package netshield;

import java.time.LocalDateTime;

/** An alert raised when a detection rule matches. */
public class Alert {
    public final String ruleId;
    public final String severity;
    public final String reason;
    public final String client;
    public final LocalDateTime time = LocalDateTime.now();

    public Alert(String ruleId, String severity, String reason, String client) {
        this.ruleId = ruleId; this.severity = severity; this.reason = reason; this.client = client;
    }
    @Override public String toString() {
        return "[" + severity + "] " + ruleId + " - " + reason + " (client " + client + ")";
    }
}
