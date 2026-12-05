# Notes: echo channel (`src/rdpeeco.rs`)

Rows `Echo channel client` and `Echo channel against a live server` in `ROADMAP.md`. Read on 2026-12-05 through
`openspecs_read` (MS-RDPEECO). No specification text is held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| 1.3 | read | The server originates every request; each request's octets go back in a response; the exchange is strictly sequential |
| 2.1 | read | Dynamic channel named `ECHO` (ANSI, NUL-terminated); opened by the server, accepted by the client |
| 2.2.1, 2.2.2 | read | `ECHO_REQUEST_PDU` and `ECHO_RESPONSE_PDU` are each only a variable-length byte array: no header, no length field |
| 3.2.1.1, 3.2.3, 3.2.5.1, 3.2.5.2 | read | The most recent request is kept in the Echo Byte Stream store and returned; no initialization |
| 4.1, 4.2 (the examples), 3.1, 5, 6 | not read | |

## Rules

| Rule | Source |
| --- | --- |
| The response carries the request octets unchanged | stated (MUST) |
| The client sends nothing unprompted | stated (3.2: no higher-layer events read; the response is sent only in answer to a request, 2.2.2) |
| A request longer than 1 MiB is not echoed; sixteen of them close the channel | chosen (the text states no bound) |
| One `ECHO` channel open at a time; a second create is refused | chosen |
| The octets are not kept after the reply (`Debug` shows counts only) | chosen |

## Observed

Windows Server 2025, 2026-12-05 (`docs/notes/live-dvc2.md`): channel id 9, priority 2, created in the opening burst; the
server sent 8-octet requests, 255 in a 60 second session, usually 20 to 40 ms apart in bursts with gaps up to 19 seconds.
All were returned with their own length. What the server does with the responses is unknown.
