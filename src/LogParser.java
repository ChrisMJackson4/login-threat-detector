import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoField;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Turns a line of auth.log into a LoginEvent. */
public class LogParser {

    // The username is chosen by whoever is connecting, so it could contain text such as
    // "from 1.2.3.4". The pattern is tied to the END of the line, so the IP we read is
    // the one sshd wrote and not one the attacker typed.
    private static final Pattern SSH_LOGIN = Pattern.compile(
            "^(?<time>\\d{4}-\\d{2}-\\d{2}T\\S+|[A-Z][a-z]{2} [ \\d]\\d \\d{2}:\\d{2}:\\d{2}) "
            + "\\S+ sshd(?:-session)?\\[\\d+\\]: "
            + "(?<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
            + "(?<user>.*) from (?<ip>\\S+) port \\d+ ssh2(?:: .*)?$");

    private final DateTimeFormatter syslogTime;

    /** @param year old-style syslog timestamps have no year, so the caller supplies it */
    public LogParser(int year) {
        syslogTime = new DateTimeFormatterBuilder()
                .appendPattern("MMM ppd HH:mm:ss")
                .parseDefaulting(ChronoField.YEAR, year)
                .toFormatter(Locale.US);
    }

    /** Returns empty for any line that is not an SSH login attempt. */
    public Optional<LoginEvent> parse(String line) {
        Matcher m = SSH_LOGIN.matcher(line);
        if (!m.matches()) {
            return Optional.empty();
        }
        try {
            String raw = m.group("time");
            LocalDateTime time = Character.isDigit(raw.charAt(0))
                    // Keep the local date and time; drop fractions and the time zone,
                    // which may be written as -06:00 or -0600.
                    ? LocalDateTime.parse(raw.substring(0, Math.min(19, raw.length())))
                    : LocalDateTime.parse(raw, syslogTime);
            boolean success = m.group("result").equals("Accepted");
            return Optional.of(new LoginEvent(time, m.group("ip"), m.group("user"), success));
        } catch (DateTimeParseException e) {
            return Optional.empty();
        }
    }
}
