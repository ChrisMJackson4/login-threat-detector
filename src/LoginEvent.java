import java.time.LocalDateTime;

/** One SSH login attempt pulled out of a log line. */
public record LoginEvent(LocalDateTime time, String ip, String user, boolean success) {
}
