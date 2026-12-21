import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** Looks for attack patterns, one source IP at a time. */
public class ThreatDetector {

    static final Duration WINDOW = Duration.ofMinutes(10);
    static final int BRUTE_FORCE_FAILURES = 5;
    static final int SPRAY_USERNAMES = 4;

    public record Alert(String severity, String type, String ip, String detail) {
    }

    public List<Alert> analyze(List<LoginEvent> events) {
        Map<String, List<LoginEvent>> byIp = events.stream()
                .collect(Collectors.groupingBy(LoginEvent::ip, TreeMap::new, Collectors.toList()));

        List<Alert> alerts = new ArrayList<>();
        byIp.forEach((ip, list) -> {
            list.sort(Comparator.comparing(LoginEvent::time));
            checkIp(ip, list, alerts);
        });
        // HIGH first, then MEDIUM
        alerts.sort(Comparator.comparing((Alert a) -> !a.severity().equals("HIGH")));
        return alerts;
    }

    private void checkIp(String ip, List<LoginEvent> events, List<Alert> alerts) {
        int mostFailures = 0;
        int mostUsers = 0;
        String compromised = null;
        String rootLogin = null;

        // Sliding window: "start" is the oldest event still within 10 minutes of "end".
        int start = 0;
        for (int end = 0; end < events.size(); end++) {
            LoginEvent now = events.get(end);
            while (Duration.between(events.get(start).time(), now.time()).compareTo(WINDOW) > 0) {
                start++;
            }

            int failures = 0;
            Set<String> users = new HashSet<>();
            for (LoginEvent e : events.subList(start, end + 1)) {
                if (!e.success()) {
                    failures++;
                    users.add(e.user());
                }
            }
            mostFailures = Math.max(mostFailures, failures);
            mostUsers = Math.max(mostUsers, users.size());

            if (now.success() && failures >= BRUTE_FORCE_FAILURES) {
                compromised = now.user();
            }
            if (now.success() && now.user().equals("root")) {
                rootLogin = now.time().toString();
            }
        }

        if (compromised != null) {
            alerts.add(new Alert("HIGH", "Possible compromise", ip,
                    "successful login as '" + compromised + "' after repeated failures"));
        }
        if (mostFailures >= BRUTE_FORCE_FAILURES) {
            alerts.add(new Alert("MEDIUM", "Brute force", ip,
                    mostFailures + " failed logins within " + WINDOW.toMinutes() + " minutes"));
        }
        if (mostUsers >= SPRAY_USERNAMES) {
            alerts.add(new Alert("MEDIUM", "Many usernames", ip,
                    mostUsers + " different usernames tried within " + WINDOW.toMinutes() + " minutes"));
        }
        if (rootLogin != null) {
            alerts.add(new Alert("MEDIUM", "Root login", ip, "root logged in at " + rootLogin));
        }
    }
}
