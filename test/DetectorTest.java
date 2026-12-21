import java.util.ArrayList;
import java.util.List;

/** Small self-contained tests, so no extra libraries are needed. */
public class DetectorTest {

    private static final LogParser PARSER = new LogParser(2026);
    private static int failed = 0;

    public static void main(String[] args) {
        check("reads a failed login",
                PARSER.parse(line("10:00:00", "Failed", "invalid user admin", "203.0.113.5"))
                        .map(e -> e.user().equals("admin") && !e.success()).orElse(false));

        check("reads an ISO timestamp",
                PARSER.parse("2026-12-20T10:00:00.123456-06:00 host sshd-session[9]: "
                        + "Accepted publickey for chris from 192.0.2.1 port 22 ssh2: ED25519 SHA256:abc")
                        .isPresent());

        check("reads a time zone written without a colon",
                PARSER.parse("2026-12-20T10:00:00.123456-0600 host sshd[9]: "
                        + "Failed password for chris from 192.0.2.1 port 22 ssh2").isPresent());

        check("ignores other lines",
                PARSER.parse("Dec 20 10:00:00 host CRON[1]: session opened").isEmpty());

        check("a fake IP inside the username is not trusted",
                PARSER.parse(line("10:00:00", "Failed", "invalid user x from 8.8.8.8 port 1 ssh2",
                                "203.0.113.5"))
                        .map(e -> e.ip().equals("203.0.113.5")).orElse(false));

        check("4 failures is not brute force", types(failures(4, 1)).isEmpty());
        check("5 failures is brute force", types(failures(5, 1)).contains("Brute force"));
        check("slow failures fall outside the window", types(failures(5, 11)).isEmpty());

        List<String> afterSuccess = new ArrayList<>(failures(5, 1));
        afterSuccess.add(line("10:06:00", "Accepted", "chris", "203.0.113.5"));
        check("success after failures is flagged", types(afterSuccess).contains("Possible compromise"));

        List<String> spray = new ArrayList<>();
        for (String user : List.of("a", "b", "c", "d")) {
            spray.add(line("10:00:00", "Failed", user, "203.0.113.5"));
        }
        check("many usernames is flagged", types(spray).equals(List.of("Many usernames")));

        System.out.println(failed == 0 ? "All tests passed." : failed + " test(s) failed.");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static String line(String time, String result, String user, String ip) {
        return "Dec 20 " + time + " host sshd[1]: " + result + " password for " + user
                + " from " + ip + " port 50000 ssh2";
    }

    private static List<String> failures(int count, int minutesApart) {
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            lines.add(line(String.format("10:%02d:00", i * minutesApart), "Failed", "chris", "203.0.113.5"));
        }
        return lines;
    }

    private static List<String> types(List<String> lines) {
        List<LoginEvent> events = lines.stream().map(PARSER::parse).flatMap(java.util.Optional::stream).toList();
        return new ThreatDetector().analyze(events).stream().map(ThreatDetector.Alert::type).toList();
    }

    private static void check(String name, boolean passed) {
        System.out.println((passed ? "PASS  " : "FAIL  ") + name);
        if (!passed) {
            failed++;
        }
    }
}
