
package netshield;

import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainServer {

    public static void main(String[] args) throws Exception {

        int port = args.length > 0
                ? Integer.parseInt(args[0])
                : ServerConfig.SERVER_PORT;

        EventLogger logger =
                new EventLogger("logs/netshield.log", true);

        DetectionEngine engine = new DetectionEngine();

        ExecutorService pool = Executors.newFixedThreadPool(
                ServerConfig.WORKER_THREADS);

        try (ServerSocket server = new ServerSocket(port)) {

            logger.log("START", "server",
                    "NetShield listening on port " + port);

            while (true) {

                Socket client = server.accept();

                pool.submit(
                        new ClientHandler(client, engine, logger));
            }

        } finally {

            pool.shutdown();
            logger.close();
        }
    }
}
