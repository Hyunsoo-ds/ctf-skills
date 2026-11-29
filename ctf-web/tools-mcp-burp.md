# CTF Web - Burp Suite MCP

## Burp Suite MCP (Wire-Level Exploitation)

### Setup

Burp Pro/Community must be running with the extension loaded — the MCP server
lives *inside* Burp, so **nothing works until Burp is up**. If the agent started
while Burp was down, the client marks the server failed and the `mcp__burp__*`
tools never appear; launch Burp *first*, then start (or restart) the agent.

**Key insight:** the documented `http://127.0.0.1:9876/sse` path 404s on current
builds — the SSE stream is served from the base URL `/`. If the client reports
"failed to connect," drop the `/sse` suffix before debugging anything else.

### Unblock the Agent First (Approval Gates)

**This is the difference between a useful Burp MCP and a hung agent.** By default
`requireHttpRequestApproval` and `requireDataAccessApproval` are both **on**, so
the first `send_http1_request` or `get_proxy_http_history` pops a modal Swing
dialog *inside Burp* and the tool call blocks until a human clicks. Verified: the
call does not merely return slowly — the JSON-RPC POST itself never gets a
response, the Burp EDT is blocked, and every other UI-touching tool hangs behind
it. An unattended agent stalls on its first request.

Before starting work, in Burp's **MCP** tab:

| Setting | Default | Set for CTF | Why |
|---------|---------|-------------|-----|
| `Require approval for HTTP requests` | on | **off** (or add auto-approve targets) | otherwise every new host blocks on a dialog |
| `Require approval for project data access` | on | **off** (or tick all three `Always allow …`) | gates HTTP history, WebSocket history, Organizer |
| `Enable tools that can edit your config` | **off** | on if you want `set_user_options` | without it those tools only return a refusal string |

Keeping approvals on is fine when you are watching the screen: the dialog offers
`Allow Once` / `Always Allow Host` / `Always Allow Host:Port` / `Deny`, and the
"always" choices append to the auto-approve list. Auto-approve entries accept
`host`, `host:port`, and `*.domain` wildcards, so `*.ctf.example.com` clears a
whole competition in one entry.

With config editing off, `set_user_options` / `set_project_options` return:
`User has disabled configuration editing. They can enable it in the MCP tab…`
— verified live, and easy to misread as a bug.

**Key insight:** MCP settings live in the extension's **project** data, not user
preferences — a temporary project resets every checkbox on each launch. Open a
*saved* project file for the competition, tick the boxes once, and the agent runs
unattended for the rest of the event.

### Core Tools (Full Signatures)

27 tools, all prefixed `mcp__burp__` (verified against server `burp-suite`
v1.1.2). **Required arguments have no defaults** — omitting `count`/`offset`
fails outright with `Fields [count, offset] are required…`, and every
request-sending tool needs the full target triple:

```text
send_http1_request(content, targetHostname, targetPort, usesHttps)
send_http2_request(pseudoHeaders, headers, requestBody, targetHostname, targetPort, usesHttps)
create_repeater_tab(content, targetHostname, targetPort, usesHttps, tabName?)
create_repeater_tab_http2(pseudoHeaders, headers, requestBody, targetHostname, targetPort, usesHttps, tabName?)
send_to_intruder(content, targetHostname, targetPort, usesHttps, tabName?)

get_proxy_http_history(count, offset)
get_proxy_http_history_regex(regex, count, offset)
get_proxy_websocket_history(count, offset)
get_proxy_websocket_history_regex(regex, count, offset)
get_organizer_items(count, offset)
get_organizer_items_regex(regex, count, offset)
get_scanner_issues(count, offset)                    # Pro only

generate_collaborator_payload(customData?)           # Pro only
get_collaborator_interactions(payloadId?)            # Pro only

url_encode(content)      url_decode(content)
base64_encode(content)   base64_decode(content)
generate_random_string(length, characterSet)

output_user_options()    output_project_options()
set_user_options(json)   set_project_options(json)    # gated, see above
set_proxy_intercept_state(intercepting)
set_task_execution_engine_state(running)
get_active_editor_contents()  set_active_editor_contents(text)
```

**Community edition has no Collaborator and no scanner.** Those three tools are
registered only when the edition is `PROFESSIONAL` — on Community they are absent
from `tools/list` entirely, so a blind-SSRF plan built around Collaborator needs
an alternative listener (`interactsh`, or your own DNS/HTTP box) before you start.

Paginated tools return the literal string `Reached end of items` once `offset`
passes the last element — that sentinel, not an empty result, is the loop
terminator. Each item is JSON, and **individual items are truncated at 5000
characters** with `... (truncated)` appended. A flag buried deep in a large
response body will be cut off: narrow with the `_regex` variant, or re-issue the
request with `send_http1_request` to get the untruncated response.

### The Target Triple: Host Header Decoupling

`targetHostname` / `targetPort` / `usesHttps` decide **where the TCP connection
goes**. No URL is parsed out of `content`, so the `Host:` header inside the
request is completely independent of the socket destination. That decoupling is a
free primitive for a whole bug family — and it is *easier* here than with `curl`,
which needs `--resolve` gymnastics:

```text
# Host header injection / password-reset poisoning / cache poisoning:
targetHostname=chall.example.com  targetPort=443  usesHttps=true
content:  GET /reset HTTP/1.1
          Host: attacker.example.net

# Virtual-host brute force against an IP, hunting an internal vhost:
targetHostname=10.0.0.5  targetPort=80  usesHttps=false
content:  GET / HTTP/1.1
          Host: admin.internal
```

**Key insight:** the triple is also the trap. `usesHttps=true` with
`targetPort=80` (or the reverse) fails at the TLS layer with a confusing error,
and a stale `Host` copied from a previous request silently routes you to the wrong
vhost. When a response makes no sense, re-check the triple before the payload.

### Raw Requests: HTTP/1.1 & What Survives the Wire

`send_http1_request` is far closer to the wire than `curl` — but it is **not
byte-exact**, and knowing exactly where it rewrites you decides whether a
smuggling challenge is solvable through MCP at all.

The extension runs `normalizeHttpContent` on every request. It splits at the
first blank line and treats the two halves differently:

| Region | Treatment |
|--------|-----------|
| **Prelude** (request line + headers) | rewritten: literal `\r\n` → real CRLF, literal `\n` → CRLF, **bare LF → CRLF**, **stray CR stripped** |
| **Body** (after the first blank line) | **verbatim** — real LFs, literal `\n`, and binary bytes all pass through untouched |

That rewrite exists because MCP clients routinely emit the four characters
`\`,`r`,`\`,`n` instead of real CR+LF in JSON string arguments, which strict
servers reject with `400`. It is a usability fix that costs you byte control over
the headers:

| Smuggling / injection trick | Survives `send_http1_request`? |
|------------------------------|-------------------------------|
| Chunk-size games, terminating `0\r\n\r\n`, the smuggled request itself (all in the **body**) | **yes** — body is verbatim |
| Duplicate `Content-Length` / `Transfer-Encoding` headers | **yes** |
| Obs-fold continuation (`\r\n\tchunked`) | **yes** — tab/space survive, CRLF is re-inserted |
| Space/tab tricks (`Transfer-Encoding : chunked`, trailing space) | **yes** |
| Vertical tab / form feed / NUL inside a header value | **yes** — only CR and LF are touched |
| **Bare-LF header terminator** (`Transfer-Encoding: chunked\nX: y`) | **no** — normalized to CRLF |
| **CR-only terminator**, `\r\rX:`, lone-CR desync | **no** — CR is stripped *without* a line break, so the two headers **merge into one corrupted value** |
| Omitting the final blank line to stall a parser | **unreliable** — `normalizeHttpContent` leaves it missing (whole input treated as prelude), but Burp's request builder may append the terminator when it serializes |

```text
send_http1_request
  targetHostname=chall.example.com  targetPort=443  usesHttps=true
  content:
    POST /login HTTP/1.1
    Host: chall.example.com
    Content-Type: application/x-www-form-urlencoded
    Content-Length: 34
    Transfer-Encoding: chunked

    0

    GET /admin HTTP/1.1
    X-Ignore: X
```

Two behaviours confirmed by capturing the raw socket on the other end, both of
which the smuggling workflow depends on:

- **`Content-Length` is never recomputed.** `Content-Length: 999` with a 5-byte
  body arrives as `Content-Length: 999` + `AAAAA`. Deliberate length/body
  mismatches — the whole basis of CL desync — pass through untouched.
- **Header order and case are preserved.** `X-Case-SeNsItIvE` arrives with its
  case intact, and duplicate `Content-Length: 5` / `Content-Length: 6` both land
  in the order given.

**Key insight:** the classic CL.TE / TE.CL desyncs work fine, because the trick
lives in the **body** and lengths are never fixed up for you. What does *not* work
is any desync that depends on a bare LF or lone CR as a **header** terminator —
that whole class is normalized away, and the lone-CR case fails *silently by
merging headers* (`Transfer-Encoding: chunked\rX-Smuggled: yes` went out as
`Transfer-Encoding: chunkedX-Smuggled: yes`), so you get a 200 and no desync
rather than an error. When a header-level trick behaves as if it vanished, it did:
drop to a raw socket (`socket`/`openssl s_client`/`pwntools`) for those, and keep
Burp MCP for everything else.

### HTTP/2: Map-Based, and Its Limits

`send_http2_request` is **not** a raw-bytes tool. It takes two JSON objects and a
body, and builds the frame for you:

```text
send_http2_request
  targetHostname=chall.example.com  targetPort=443  usesHttps=true
  pseudoHeaders: {"method":"POST","path":"/admin","scheme":"https","authority":"chall.example.com"}
  headers:       {"content-type":"application/json"}
  requestBody:   {"id":1}
```

Pseudo-headers are auto-prefixed with `:` (pass `method` or `:method`, both work)
and emitted in the order `:scheme, :method, :path, :authority`; any extra key you
add is appended, which is what makes **pseudo-header injection** reachable. But
because both arguments are maps with lowercased keys, two things are impossible:

- **duplicate headers** — a JSON object cannot hold `content-length` twice, so
  H2 duplicate-header desyncs are out
- **uppercase header names** — keys are lowercased before framing, killing
  H2-downgrade tricks that rely on case surviving to the back end

**Key insight:** use `send_http2_request` for H2.CL/H2.TE smuggling (put the
conflicting `content-length`/`transfer-encoding` in `headers`, the smuggled
request in `requestBody`) and for CRLF-in-header-value and pseudo-header
injection — those *are* reachable and `curl` cannot express them. For duplicate
or case-sensitive H2 headers, you need a raw H2 client
(`h2spec`, `hyper-h2`, Burp's own Repeater in HTTP/2 mode with inspector edits).

### Repeater & Intruder: Staging Only, No Results

Read this before planning any brute force around Intruder: **`send_to_intruder`
and `create_repeater_tab` only *stage* a request.** They return `Executed tool`
and nothing else. There is **no MCP tool to start an Intruder attack, set payload
positions, or read attack results**, and none to read a Repeater response. A human
must click in the Burp UI for anything to happen.

```text
create_repeater_tab       # parks a request in a tab for a HUMAN to iterate on
send_to_intruder          # parks a request in Intruder for a HUMAN to configure
```

So for automated fuzzing the agent has exactly two real options:

```bash
# 1. Loop send_http1_request yourself — full response text comes back every call,
#    so grep-extract in the agent loop. Best when each probe needs wire control.
# 2. Shell out to ffuf/requests — far faster for wordlist work:
ffuf -u https://chall.example.com/FUZZ -w wordlist.txt -mc 200,302 -t 40
```

**Key insight:** the earlier assumption that "Burp's engine handles concurrency
and grep-match extraction for you" does not hold over MCP — that is true of
Intruder *the GUI*, not of the MCP surface. Treat `send_to_intruder` as a handoff
to the human operator (useful when you want them to take over a promising
request), and drive automated fuzzing with `ffuf` or a `send_http1_request` loop.

### Mining Proxy History

Everything that passes through Burp's **proxy** is queryable — and that word is
load-bearing. Requests you send with `send_http1_request` go through Burp's HTTP
engine, *not* the proxy listener, so **they never appear in proxy history** —
verified: seven `send_http1_request` calls left the history returning
`Reached end of items`, while one `curl -x http://127.0.0.1:8080` showed up
immediately. The
history is only as rich as the traffic a browser or client actually pushed through
port 8080 first. Get traffic in before you mine it:

```bash
# Playwright MCP through Burp's proxy — this is the pairing that makes both useful:
npx @playwright/mcp@latest --proxy-server http://127.0.0.1:8080 --ignore-https-errors
# Anything else: point it at the proxy the usual way
curl -x http://127.0.0.1:8080 -k https://chall.example.com/
export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080
```

`--ignore-https-errors` matters: without Burp's CA installed, every HTTPS
navigation fails on a cert error and history stays empty.

Then mine it — remembering `count` and `offset` are **required**:

```text
get_proxy_http_history         count=50 offset=0     # walk the whole history
get_proxy_http_history_regex   count=20 offset=0 regex="Authorization: Bearer [\w.-]+"
get_proxy_http_history_regex   count=20 offset=0 regex="/api/v[0-9]+/[a-z]+"
get_proxy_http_history_regex   count=20 offset=0 regex="flag\{|secret|api[_-]?key"
get_proxy_websocket_history_regex count=50 offset=0 regex="flag|secret|token"
```

Each item comes back as `{"request":"…","response":"…","notes":"…"}` with full raw
headers and bodies in the two strings. The regex is a **Java `Pattern`** matched
against that whole serialized item, so one pattern sweeps headers, bodies, and
URLs at once — verified: `(?i)flag\{` against captured traffic returns the item
whose *response body* held the flag.
Java regex means `\w`, `(?i)`, and lookahead all work; it does *not* mean PCRE
recursion. Page with `offset += count` until you get `Reached end of items`, and
remember each item is cut at 5000 characters.

### Collaborator: Blind SSRF / XXE / OOB

**Pro only** — these two tools are not registered on Community at all.

```text
generate_collaborator_payload
# -> Payload: <31-char-subdomain>.oastify.com     (unique per call)
#    Payload ID: <31-char-subdomain>
#    Collaborator server: oastify.com

# inject the payload into the target (SSRF url=, XXE SYSTEM, DNS exfil, etc.)
send_http1_request ... http://<31-char-subdomain>.oastify.com/x ...

get_collaborator_interactions                    # all interactions
get_collaborator_interactions payloadId="<31-char-subdomain>"
# -> "No interactions detected"  or JSON per hit (type, timestamp, client IP, protocol data)
```

Two arguments the tool list barely hints at, both worth using:

- **`payloadId`** filters interactions to one payload. Generate a *separate*
  payload per injection point, then poll each ID — the hit tells you **which**
  parameter is vulnerable without a second round of testing. Without the filter
  you get every interaction and have to correlate by hand.
- **`customData`** bakes a label into the payload subdomain, so the callback
  itself identifies the injection point. **Hard limit: ≤16 alphanumeric
  characters** — verified, `"sqli-param-id"` is rejected for the hyphens with
  `Length of custom data must not exceed 16 alphanumeric characters`. Use short
  alnum tags like `xxe1`, `hdr2`, `ssrfurl`.

Collaborator catches **DNS, HTTP and SMTP**. The DNS channel is the important one:
it fires even when all egress HTTP is blocked, and a Java/PHP target that merely
*resolves* your hostname has already proven the SSRF. `No interactions detected`
is normal for the first few seconds — poll again before declaring a payload dead.

### Scanner, Encoding & Utilities

```text
get_scanner_issues count=20 offset=0     # Pro: READ issues that already exist
url_encode / url_decode                  # Burp's own encoders, no shelling out
base64_encode / base64_decode            # unwrap tokens, cookies, JWT segments
generate_random_string                   # cache-buster / unique marker values
```

`get_scanner_issues` is **read-only, and there is no MCP tool to start a scan.**
On a fresh project it returns `Reached end of items`. In practice what shows up is
Burp's *passive* findings on traffic that already crossed the proxy, so it is only
useful after you have browsed the app through port 8080 — and an active scan still
needs a human to right-click → Scan.

`generate_random_string(length, characterSet)` — **`characterSet` is a literal
alphabet, not an enum name.** Verified: `characterSet="HEX"` returns
`XHHEHXXXEEXEHHHXXHEX` (drawn from the letters H, E, X), not hex digits. Pass the
actual characters: `"0123456789abcdef"` → `f47a80c30a807ee9cdd6`.

`set_proxy_intercept_state(intercepting=false)` is worth calling **defensively at
the start of a session**: if intercept was left on, every proxied request stalls in
the Intercept tab and both Playwright and the app appear to hang.
`set_task_execution_engine_state(running=false)` pauses Burp's background tasks —
useful to stop crawl/scan traffic from touching a fragile or rate-limited challenge
while you work by hand.

### Fast Path: Zero to Flag

Order the calls so each one either yields the flag or narrows the surface:

```text
1. set_proxy_intercept_state intercepting=false        # clear a stale intercept
2. Browse the app through Burp (Playwright MCP with --proxy-server, or curl -x)
3. get_proxy_http_history_regex regex="(?i)flag\{"     # free win check
4. get_proxy_http_history_regex regex="(?i)set-cookie|authorization|api[_-]?key|csrf"
5. get_proxy_http_history_regex regex="/api/|\.js(\?|$)|graphql"   # map the surface
6. send_http1_request on the interesting endpoints — payloads, auth bypass, IDOR
7. Blind/no-reflection bug? generate_collaborator_payload per injection point,
   inject, then get_collaborator_interactions payloadId=<id>
8. Need volume? ffuf or a send_http1_request loop — NOT send_to_intruder
```
