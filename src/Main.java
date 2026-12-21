import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Year;
import java.util.ArrayList;
import java.util.List;

/** Usage: java -cp out Main path/to/auth.log */
public class Main {

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Usage: java -cp out Main <log file>");
            System.exit(1);
        }

        LogParser parser = new LogParser(Year.now().getValue());
        List<LoginEvent> events = new ArrayList<>();

        // Logs can contain odd bytes sent by attackers, so replace them instead of crashing.
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Files.newInputStream(Path.of(args[0])), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                parser.parse(line).ifPresent(events::add);
            }
        } catch (IOException e) {
            System.err.println("Could not read " + args[0] + ": " + e.getMessage());
            System.exit(1);
        }

        List<ThreatDetector.Alert> alerts = new ThreatDetector().analyze(events);
        System.out.println("Login attempts read: " + events.size());
        System.out.println("Alerts: " + alerts.size());
        for (ThreatDetector.Alert a : alerts) {
            System.out.printf("[%-6s] %-19s %-15s %s%n",
                    a.severity(), a.type(), clean(a.ip()), clean(a.detail()));
        }
    }

    /** Stops attacker-chosen text from sending control codes to the terminal. */
    static String clean(String text) {
        return text.replaceAll("\\p{Cntrl}", "?");
    }
}
