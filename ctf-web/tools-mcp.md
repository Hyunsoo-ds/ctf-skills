# CTF Web - MCP Server Integration

Two MCP servers matter for web challenges, and they attack from opposite sides:

- **Playwright MCP** drives a real browser (Chromium/Firefox/WebKit) from the
  agent — for bugs where the *browser* is part of the vulnerability (DOM XSS,
  admin-bot simulation, SPA client secrets, multi-step authenticated flows).
- **Burp Suite MCP** exposes a running Burp to the agent — for the *wire*
  (header-level HTTP/1.1 and HTTP/2 control, request smuggling, out-of-band
  callbacks via Collaborator, mining traffic already captured in the proxy).

They pair, and the pairing needs one flag: launch Playwright MCP with
`--proxy-server http://127.0.0.1:8080 --ignore-https-errors`, browse the app in
that browser, then mine Burp's proxy history for the API surface the JavaScript
exercised. Without the proxy flag the two servers never see each other's traffic.

## Table of Contents
- [Playwright MCP (Browser Automation)](#playwright-mcp-browser-automation)
  - [Core Tools](#core-tools)
  - [DOM, Console & Network Inspection](#dom-console--network-inspection)
  - [Authenticated Flows & File Upload](#authenticated-flows--file-upload)

---

## Playwright MCP (Browser Automation)

### Core Tools

- Navigation: `browser_navigate`, `browser_navigate_back`, `browser_tabs`
- Read state: `browser_snapshot` (accessibility tree — the primary "see the page"
  tool; `depth` to trim, `target` to scope, `filename` to offload),
  `browser_find` (regex/text search **over** the snapshot — far cheaper when you
  only need one element or one value), `browser_take_screenshot`,
  `browser_console_messages`, `browser_network_requests` → `browser_network_request`
- Interact: `browser_click`, `browser_type`, `browser_fill_form`, `browser_press_key`,
  `browser_select_option`, `browser_hover`, `browser_drag`, `browser_drop`,
  `browser_file_upload`, `browser_handle_dialog`, `browser_resize`
- Script: `browser_evaluate` (JS in page context; `filename` to offload big dumps),
  `browser_wait_for`, `browser_run_code_unsafe` (arbitrary Playwright code against
  the `page` object — `page.route` interception, multi-page flows, raw
  `page.request`; RCE-equivalent, so reach for it only when the structured tools
  cannot express the step)

**Two tools, not one, for network.** `browser_network_requests` returns *only* a
numbered list of `[METHOD] url => [status]` — **no headers and no bodies**. The
tokens, session IDs and flags live in the bodies, which you must fetch per
request:

```text
browser_network_requests static=false filter="/api/"   # narrow the list first
browser_network_request index=2 part="response-body"   # ← the actual payload
# part = request-headers | request-body | response-headers | response-body
```

Verified end to end: a `fetch('/api/token')` returning
`{"status":"ok","token":"flag{...}"}` shows up in `browser_network_requests` as
nothing more than `[GET] /api/token => [200] OK`; only
`browser_network_request part="response-body"` yields the flag.

**Defaults that hide evidence:**

- `browser_network_requests` needs `static` explicitly; `static=false` omits
  images/fonts/scripts (usually what you want, but say so).
- `browser_console_messages` defaults to `all=false` — **only messages since the
  last navigation**. A flag logged during initial page load disappears after you
  navigate again. Pass `all=true` when hunting. `level` defaults to `info`
  (each level includes more severe ones).

**Artifacts land on disk, in your working directory.** Snapshots, console logs,
and any response body the server did not send as plain text are written to
`.playwright-mcp/` in the process CWD and returned to you as a *path*, not
inline content — read the file to see it. Add `.playwright-mcp/` to `.gitignore`
so a browser-driven challenge does not end up committed.

**Key insight:** `browser_snapshot` returns a structured accessibility tree with
stable element refs — prefer it over screenshots for deciding what to click/type.
When you already know what you are looking for, `browser_find` beats a full
snapshot: it returns just the matching nodes plus context, at a fraction of the
tokens.

### DOM, Console & Network Inspection

```text
browser_navigate "https://chall.example.com/app"
browser_find text="flag"        # cheapest first pass over the rendered page
browser_snapshot depth=6        # accessibility tree: hidden inputs, roles, refs
browser_evaluate "() => window.__APP_STATE__"   # dump SPA state / client secrets
browser_evaluate "() => [...document.scripts].map(s => s.src)"  # enumerate JS bundles
browser_network_requests static=false           # discover the endpoints...
browser_network_request index=<n> part="response-body"   # ...then read the payload
browser_console_messages level="info" all=true  # source maps, debug leaks, stack traces
```

### Authenticated Flows & File Upload

```text
browser_navigate "https://chall.example.com/login"
browser_fill_form               # username/password fields (refs from snapshot)
browser_click <login button ref>
browser_wait_for "Dashboard"    # wait for post-login state
# session cookies now persist in the browser context for subsequent requests
browser_file_upload "/tmp/shell.png"   # drive an upload-to-RCE flow in-browser
```
