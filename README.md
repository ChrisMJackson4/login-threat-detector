# login-threat-detector

A Java tool that reads a Linux SSH authentication log and flags suspicious login activity.

## What it detects

| Alert | Severity | Rule (per source IP, within 10 minutes) |
|---|---|---|
| Possible compromise | HIGH | A successful login after 5 or more failures |
| Brute force | MEDIUM | 5 or more failed logins |
| Many usernames | MEDIUM | 4 or more different usernames failed |
| Root login | MEDIUM | A successful login as `root` |

## Run it

Needs Java 17 or newer. From this folder:

```
javac -d out src/*.java test/*.java
java -cp out DetectorTest
java -cp out Main samples/sample-auth.log
```

The sample log is made up and uses IP addresses reserved for documentation.

On Ubuntu the real log is `/var/log/auth.log`. Fedora keeps it in the journal, so export it first:

```
sudo journalctl -t sshd -t sshd-session -o short-iso-precise > ssh.log
```

## Design notes

- The username in a log line is chosen by whoever is connecting, so the parser reads the IP from the end of the line. A username containing `from 8.8.8.8` cannot frame another address.
- Control characters are removed before printing, so log text cannot manipulate the terminal.

## Limitations

- Old-style timestamps have no year, so the current year is assumed. A log that spans New Year will be ordered wrongly.
- Attacks spread across many IP addresses, or slower than the time window, are not detected.
- `message repeated N times` lines are not counted.
- Only SSH password and public key logins are read.

Built with help from an AI coding assistant (Claude).
