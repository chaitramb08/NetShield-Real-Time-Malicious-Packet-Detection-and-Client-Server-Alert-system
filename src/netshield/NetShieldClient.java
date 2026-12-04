package netshield;

import java.io.*;
import java.net.Socket;

/** Test client. Usage: NetShieldClient <host> <port> <clientId> <message...> (each arg after clientId = one payload line). */
public class NetShieldClient {
    public static void main(String[] args) throws Exception {
        String host = args[0]; int port = Integer.parseInt(args[1]); String id = args[2];
        try (Socket s = new Socket(host, port);
             BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream()));
             PrintWriter out = new PrintWriter(s.getOutputStream(), true)) {
            for (int i = 3; i < args.length; i++) {
                String m = args[i].startsWith("RAW:") ? args[i].substring(4) : "TYPE=DATA;CLIENT=" + id + ";PAYLOAD=" + args[i];
                out.println(m);
                String shown = m.length() > 60 ? m.substring(0, 57) + "..." : m;
                System.out.println("SENT : " + shown);
                System.out.println("REPLY: " + in.readLine());
            }
        }
    }
}
