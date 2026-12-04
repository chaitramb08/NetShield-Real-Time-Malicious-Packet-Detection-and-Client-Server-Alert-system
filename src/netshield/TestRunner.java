package netshield;

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Executes the NetShield test plan against a running server. Each scenario uses its own loopback address (127.x.y.z) as client key. */
public class TestRunner {
    static final int PORT = 5050;
    static int ipCounter = 10;
    static synchronized String nextIp() { int n = ipCounter++; return "127.0." + (n / 250) + "." + (n % 250 + 1); }

    static class Conn implements AutoCloseable {
        Socket s; BufferedReader in; PrintWriter out;
        Conn(String ip) throws IOException {
            s = new Socket(InetAddress.getByName("127.0.0.1"), PORT, InetAddress.getByName(ip), 0);
            in = new BufferedReader(new InputStreamReader(s.getInputStream()));
            out = new PrintWriter(s.getOutputStream(), true);
        }
        String send(String m) throws IOException { out.println(m); return in.readLine(); }
        public void close() throws IOException { s.close(); }
    }
    static String msg(String id, String payload) { return "TYPE=DATA;CLIENT=" + id + ";PAYLOAD=" + payload; }
    static String rules(String resp) { return resp == null ? "NULL" : resp.replace("STATUS=ALERT;", "").replace("RULE=", ""); }

    static List<String[]> results = new ArrayList<>();
    static void tc(String id, String scenario, String expected, String actual, boolean pass) {
        results.add(new String[]{id, scenario, expected, actual, pass ? "PASS" : "FAIL"});
        System.out.printf("%-6s %-42s expected=%-22s actual=%-28s %s%n", id, scenario, expected, actual, pass ? "PASS" : "FAIL");
    }

    public static void main(String[] a) throws Exception {
        System.out.println("=== NetShield functional test run ===");
        // TC-01 / TC-02: server reachable, connection accepted
        try (Conn c = new Conn(nextIp())) { tc("TC-01", "Server started on port " + PORT, "port accepts TCP", "connected", true);
            tc("TC-02", "Connect one valid client", "connection accepted", "connected", c.s.isConnected()); }
        // TC-03 normal message
        try (Conn c = new Conn(nextIp())) { String r = c.send(msg("client01", "hello"));
            tc("TC-03", "Normal text message", "STATUS=OK", r, "STATUS=OK;MESSAGE=Received".equals(r)); }
        // TC-04 empty / malformed
        try (Conn c = new Conn(nextIp())) { String r1 = c.send(""); String r2 = c.send("garbage-without-format");
            tc("TC-04", "Empty and malformed messages", "ALERT NS-01 (x2)", rules(r1) + "," + rules(r2), r1.contains("NS-01") && r2.contains("NS-01")); }
        // TC-05 oversized
        try (Conn c = new Conn(nextIp())) { String r = c.send(msg("c5", "A".repeat(1500))); String r2 = c.send(msg("c5", "still-alive"));
            tc("TC-05", "Message above 1024-char limit", "ALERT NS-02, no crash", rules(r) + "/" + (r2.contains("OK") ? "alive" : "dead"), r.contains("NS-02") && r2.contains("STATUS=OK")); }
        // TC-06 suspicious marker
        try (Conn c = new Conn(nextIp())) { String r = c.send(msg("c6", "run CMD_EXEC now"));
            tc("TC-06", "Suspicious marker CMD_EXEC", "ALERT NS-03", rules(r), r.contains("NS-03")); }
        // TC-07 repeated invalid (5 within window)
        try (Conn c = new Conn(nextIp())) { String last = null; int firstAt = -1;
            for (int i = 1; i <= 6; i++) { last = c.send("bad" + i); if (firstAt < 0 && last.contains("NS-04")) firstAt = i; }
            tc("TC-07", "6 consecutive invalid requests", "NS-04 from 5th request", "NS-04 first at #" + firstAt, firstAt == 5); }
        // TC-08 rapid requests
        try (Conn c = new Conn(nextIp())) { int firstAt = -1; String r = null;
            for (int i = 1; i <= 25; i++) { r = c.send(msg("c8", "ping" + i)); if (firstAt < 0 && r.contains("NS-05")) firstAt = i; }
            tc("TC-08", "25 rapid valid requests in <10 s", "NS-05 from 21st request", "NS-05 first at #" + firstAt, firstAt == 21); }
        // TC-09 concurrency: 10 clients in parallel
        {
            ExecutorService ex = Executors.newFixedThreadPool(10); List<Future<Boolean>> fs = new ArrayList<>();
            for (int i = 0; i < 10; i++) { final String ip = nextIp(), id = "par" + i;
                fs.add(ex.submit(() -> { try (Conn c = new Conn(ip)) { for (int k = 0; k < 10; k++) if (!c.send(msg(id, "m" + k)).contains("STATUS=OK")) return false; return true; } })); }
            int ok = 0; for (Future<Boolean> f : fs) if (f.get()) ok++; ex.shutdown();
            tc("TC-09", "10 simultaneous clients x 10 messages", "10/10 sessions OK", ok + "/10 sessions OK", ok == 10);
        }
        // TC-10 abrupt disconnect then server continues
        {
            Conn c = new Conn(nextIp()); c.out.println(msg("c10", "x")); c.s.setSoLinger(true, 0); c.s.close();
            Thread.sleep(300);
            try (Conn d = new Conn(nextIp())) { String r = d.send(msg("c10b", "after-disconnect"));
                tc("TC-10", "Abrupt client disconnect, then new client", "server keeps serving", r, r.contains("STATUS=OK")); }
        }

        // ---------- Labelled detection set ----------
        System.out.println("\n=== Labelled detection set ===");
        List<String[]> set = new ArrayList<>(); // {label(N/S), category, rawMessage}
        String[] normal = {"hello","status","order 1042","get profile","ping","list files","weather today","login ok","logout","sync data",
            "update settings","read inbox","fetch report","search networks","tcp handshake notes","show time","version","help","upload done","download ready",
            "temperature 24C","chat message one","chat message two","backup complete","refresh","heartbeat","room 5","user list","menu","good morning",
            "invoice 77","cart add","cart remove","profile photo","ack","bye","thanks","queue status","ready","metrics"};
        for (String p : normal) set.add(new String[]{"N", "normal", msg("cli", p)});
        set.add(new String[]{"N", "benign-lookalike", msg("cli", "how to drop table legs")});     // contains 'drop table'
        set.add(new String[]{"N", "benign-lookalike", msg("cli", "admin_override policy explained in the manual")});
        String[] markers = {"ADMIN_OVERRIDE","CMD_EXEC","DROP TABLE users","../../etc/passwd"};
        int mi = 0; for (int i = 0; i < 12; i++) set.add(new String[]{"S", "marker", msg("atk", "run " + markers[mi++ % markers.length] + " " + i)});
        for (int i = 0; i < 4; i++) set.add(new String[]{"S", "marker-lowercase", msg("atk", "cmd_exec please " + i)});
        for (int i = 0; i < 6; i++) set.add(new String[]{"S", "malformed", "junk-message-" + i});
        for (int i = 0; i < 4; i++) set.add(new String[]{"S", "oversized", msg("atk", "B".repeat(1100 + i))});
        for (int i = 0; i < 3; i++) set.add(new String[]{"S", "empty", ""});
        String[] obf = {"C-M-D_E-X-E-C", "admin override", "cmd%5fexec", "DROP/**/TABLE users"};
        for (String o : obf) set.add(new String[]{"S", "obfuscated-marker", msg("atk", "run " + o)});
        int TP = 0, FP = 0, FN = 0, TN = 0; Map<String,int[]> cat = new LinkedHashMap<>();
        for (String[] t : set) {
            try (Conn c = new Conn(nextIp())) {
                String r = c.send(t[2]); boolean flagged = r != null && r.startsWith("STATUS=ALERT");
                boolean sus = t[0].equals("S");
                if (sus && flagged) TP++; else if (sus) FN++; else if (flagged) FP++; else TN++;
                int[] v = cat.computeIfAbsent(t[1], k -> new int[2]); v[0]++; if (flagged) v[1]++;
            }
        }
        System.out.println("Messages: " + set.size() + "  TP=" + TP + " FP=" + FP + " FN=" + FN + " TN=" + TN);
        double prec = TP / (double) (TP + FP), rec = TP / (double) (TP + FN), f1 = 2 * prec * rec / (prec + rec), acc = (TP + TN) / (double) set.size();
        System.out.printf("Precision=%.3f Recall=%.3f F1=%.3f Accuracy=%.3f%n", prec, rec, f1, acc);
        for (Map.Entry<String,int[]> e : cat.entrySet()) System.out.println("CAT " + e.getKey() + " total=" + e.getValue()[0] + " flagged=" + e.getValue()[1]);

        // ---------- Latency ----------
        System.out.println("\n=== Response time ===");
        List<Double> lat = new ArrayList<>();
        for (int i = 0; i < 30; i++) try (Conn c = new Conn(nextIp())) { for (int k = 0; k < 15; k++) { long t0 = System.nanoTime(); c.send(msg("lat", "p" + k)); lat.add((System.nanoTime() - t0) / 1e6); } }
        try (PrintWriter pw = new PrintWriter("results_latency.csv")) { for (double d : lat) pw.println(d); }
        Collections.sort(lat); double avg = lat.stream().mapToDouble(d -> d).average().orElse(0);
        System.out.printf("LAT samples=%d avg=%.3f ms median=%.3f ms p95=%.3f ms max=%.3f ms%n", lat.size(), avg, lat.get(lat.size()/2), lat.get((int)(lat.size()*0.95)), lat.get(lat.size()-1));

        // ---------- Concurrency / throughput ----------
        System.out.println("\n=== Throughput ===");
        int[] levels = {1, 5, 10, 25, 50};
        final int PER = 400, REPS = 3; PrintWriter thr = new PrintWriter("results_throughput.csv");
        for (int n : levels) {
            double sumThr = 0; int totalResp = 0, totalFail = 0;
            for (int rep = 0; rep < REPS; rep++) {
                ExecutorService ex = Executors.newFixedThreadPool(n); AtomicInteger done = new AtomicInteger(); AtomicInteger fail = new AtomicInteger();
                List<String> ips = new ArrayList<>(); for (int i = 0; i < n; i++) ips.add(nextIp());
                CountDownLatch go = new CountDownLatch(1); List<Future<?>> fs = new ArrayList<>();
                for (int i = 0; i < n; i++) { final String ip = ips.get(i); fs.add(ex.submit(() -> { try (Conn c = new Conn(ip)) { go.await();
                    for (int k = 0; k < PER; k++) { String r = c.send(msg("th", "m" + k)); if (r != null && r.startsWith("STATUS=")) done.incrementAndGet(); else fail.incrementAndGet(); } } catch (Exception e) { fail.incrementAndGet(); } })); }
                long t0 = System.nanoTime(); go.countDown(); for (Future<?> f : fs) f.get(); double sec = (System.nanoTime() - t0) / 1e9; ex.shutdown();
                sumThr += done.get() / sec; totalResp += done.get(); totalFail += fail.get();
            }
            System.out.printf("THR clients=%d responses=%d failed=%d mean_throughput=%.0f msg/s%n", n, totalResp, totalFail, sumThr / REPS); thr.println(n + "," + Math.round(sumThr / REPS));
        }
        thr.close();
        System.out.println("\nSUMMARY passed=" + results.stream().filter(r -> r[4].equals("PASS")).count() + "/" + results.size());
    }
}
