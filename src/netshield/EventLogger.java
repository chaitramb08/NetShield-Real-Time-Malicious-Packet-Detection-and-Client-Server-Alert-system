
package netshield;

import java.io.*;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class EventLogger {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private final PrintWriter writer;

    public EventLogger(String path, boolean echo) throws IOException {

        Path logPath = Paths.get(path);
        Files.createDirectories(logPath.getParent());

        writer = new PrintWriter(
                new BufferedWriter(
                        new FileWriter(path, true)), true);
    }

    public synchronized void log(
            String type, String client, String message) {

        String line = LocalDateTime.now().format(FORMAT)
                + " | " + type
                + " | " + client
                + " | " + message;

        writer.println(line);
        System.out.println(line);
    }

    public void close() {
        writer.close();
    }
}
