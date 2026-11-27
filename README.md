cat << 'EOF' > ~/src/ocs/README.md
# OCS (OverIP Cisco Scanner) - Modernized v0.1

Originally written in C in January 2005 (`OverIP`), **OCS** is a lightweight command-line utility for auditing Telnet access and default/enable credentials on lab or authorized Cisco network equipment.

## What Was Modernized
- **Memory & buffer safety:** Fixed out-of-bounds octet parsing and null-termination issues, replacing unsafe string concatenation with bounds-checked operations.
- **Thread & socket hygiene:** Passed per-target structs instead of mutating shared globals across threads, removed uninitialized socket closes, and replaced `alarm()`/`SIGALRM` thread exits with `SO_RCVTIMEO` / `SO_SNDTIMEO` socket timeouts.
- **IPv4 range handling & CLI options:** Replaced manual octet loops with `inet_pton` / host-order `uint32_t` range iteration and added `-p <port>` and `-t <timeout_sec>` flags via `getopt`.

## Build

```bash
gcc -Wall -Wextra -O2 ocs.c -o ocs -lpthread
```

## Usage

```bash
./ocs [-p port] [-t timeout_sec] <start_ip> <end_ip>
```

Example (single host on a custom test port with a 3-second I/O timeout):

```bash
./ocs -p 2323 -t 3 127.0.0.1 127.0.0.1
```

## Disclaimer
For authorized security testing, education, and personal lab equipment only. Licensed under the GNU GPL (see header in `ocs.c`).
EOF