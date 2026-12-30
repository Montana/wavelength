# Safety

**Only capture on networks that you own or have permission to monitor.** In many places, recording other people's
traffic without permission is against the law.

- This is an early version. It reads untrusted data from the network, and nobody has reviewed its security independently.
- Run it under your normal account, not as root. After you allow capture, any program under your account can capture
  packets until you restart. To undo it sooner, run `sudo chown root /dev/bpf*`.
- Captures, log files, reports and HTTPS key files can contain passwords and private messages. Never attach them to a bug
  report or put them online. Use the sample capture, which is invented, to show a problem.
- HTTPS traffic is only readable if the browser's own user has it save its keys. The app does not intercept connections.
- An alarm rule can run a program. Only add rules and commands that you understand.

If you find a security problem, please report it privately to whoever gave you this copy, not in a public post.
