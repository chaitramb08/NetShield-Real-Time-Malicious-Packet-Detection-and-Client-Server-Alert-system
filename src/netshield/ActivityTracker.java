
package netshield;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ActivityTracker {

    private final Map<String, Deque<Long>> requests =
            new ConcurrentHashMap<>();

    private final Map<String, Deque<Long>> invalids =
            new ConcurrentHashMap<>();

    private int record(Map<String, Deque<Long>> map,
                       String key, long now) {

        Deque<Long> dq =
                map.computeIfAbsent(key, k -> new ArrayDeque<>());

        synchronized (dq) {

            dq.addLast(now);

            long cutoff =
                    now - ServerConfig.RATE_WINDOW_SECONDS * 1000L;

            while (!dq.isEmpty() && dq.peekFirst() < cutoff) {
                dq.pollFirst();
            }

            return dq.size();
        }
    }

    public int recordRequest(String key, long now) {
        return record(requests, key, now);
    }

    public int recordInvalid(String key, long now) {
        return record(invalids, key, now);
    }
}
