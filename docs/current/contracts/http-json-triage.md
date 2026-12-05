# HTTP and JSON triage evidence

`CrackmeTriage` retains bounded ASCII/UTF-16 multiline literals, individual headers,
HTTP request/status templates and syntactically valid JSON containers (depth <= 32).
Exact HTTP payload arguments can identify JSON request-body candidates; known byte
counts and truncation constrain that evidence. Generic InternetWriteFile is not
HTTP-specific. Payload URLs never acquire transport-destination authority. JSON
literals near send/read code retain unknown direction and cannot create Decision
evidence; API status returns and initial output-buffer contents are not received
response data. Network argument previews are restored only from the same image's
exact string address, with bounds and truncation retained. Runtime-built, encrypted,
incomplete or deeply nested payloads may remain unidentified. The file scanner's
four-character minimum also omits standalone empty containers.

`crackme_triage_test` covers typed request bodies, lengths, multiline headers,
template coordinates and false endpoint/decision promotion. `triage_reducer_owner_test`
covers actual decoded argument previews, exact image-string recovery and limits.
See [analysis ownership](analysis.md#triage-evidence-owners) and
[function naming](backtrace.md#function-name-accuracy-and-backtrace) for related constraints.
