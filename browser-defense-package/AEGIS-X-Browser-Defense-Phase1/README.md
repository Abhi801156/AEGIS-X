# AEGIS-X Browser Defense — Phase 1 (Chrome Extension + local event intake)

This is a local prototype starter for the existing `C:\Users\HP\AEGIS-X` project.

## What this phase does

- Checks the URL of top-level HTTP/HTTPS navigations using **local heuristics** (numeric-IP hosts, punycode labels, embedded URL credentials, sensitive-action words in complex hostnames, link-shorteners, long hostnames, and executable/script-looking paths).
- Shows a badge on the Chrome extension icon for medium/high heuristic scores.
- Reports only medium-or-higher assessments to the local FastAPI server. It sends the **origin only** (scheme + hostname + port) rather than page paths, query strings, fragments, credentials, page text, or email contents.
- Saves browser assessments to `data/browser_events.json` and attempts to add an event row to the existing SQLite `events` table. If that database insert works, the event can also appear in the current `GET /api/events` endpoint.
- Includes an optional, small static rule list for blocking requests to several known ad/tracker domains. The list is only a starter; it is not a comprehensive ad blocker and may affect page functionality.

## Important limitations

- URL heuristics are not a threat-intelligence feed and will miss many phishing sites. A low score does **not** mean a site is safe.
- This phase does not inspect Gmail/email content, does not read page contents, does not automatically block a suspicious page navigation, and does not turn browser assessments into `WARN`/`ASK_USER` response-engine decisions. It records browser risk events first, so we can verify the data flow before connecting it to the decision engine/dashboard.
- Do not use a real phishing/malware website for testing. Use safe, known examples of URL patterns or local test URLs.
- Keep FastAPI bound to `127.0.0.1`, not `0.0.0.0`, for this unauthenticated local prototype.

## Step 1 — Copy the API router

1. In your AEGIS-X root, create the folder if it does not already exist:
   `C:\Users\HP\AEGIS-X\api\`
2. Copy `backend\browser_defense.py` from this ZIP to:
   `C:\Users\HP\AEGIS-X\api\browser_defense.py`
3. Open `C:\Users\HP\AEGIS-X\api\main.py`.
4. Add this import alongside the other imports:

   ```python
   from api.browser_defense import router as browser_defense_router
   ```

5. After the existing `app.add_middleware(CORSMiddleware, ...)` block, add:

   ```python
   app.include_router(browser_defense_router)
   ```

6. Save the file. Do not replace the entire `api/main.py` with this package; it is only a small router integration.

## Step 2 — Set CORS for your extension

The local API already allows the React dashboard origins. The extension needs its own exact origin too.

1. First load the extension using Step 3 below.
2. Open `chrome://extensions` and copy the extension **ID** (the long 32-character value).
3. In `api/main.py`, add this exact origin to the existing `allow_origins` list:

   ```python
   "chrome-extension://PASTE_EXTENSION_ID_HERE",
   ```

   Replace the placeholder with the ID you copied; do not leave the placeholder text.
4. Save the file and restart FastAPI.

## Step 3 — Load the Chrome extension

1. Extract the ZIP.
2. In Chrome, open `chrome://extensions`.
3. Turn on **Developer mode**.
4. Click **Load unpacked**.
5. Select the `chrome-extension` folder inside the extracted ZIP (the folder containing `manifest.json`).
6. Pin **AEGIS-X Browser Defense** from Chrome's Extensions puzzle-piece menu for easy access.

The manifest asks for broad HTTP/HTTPS host access because it must see top-level navigation URLs. Review the permission prompt before accepting it. Chrome extension permissions are documented at https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions/.

## Step 4 — Restart/check FastAPI

Open a terminal in `C:\Users\HP\AEGIS-X` and run:

```powershell
.\.venv\Scripts\python.exe -m py_compile api\browser_defense.py
.\.venv\Scripts\python.exe -m py_compile api\main.py
.\.venv\Scripts\python.exe -m uvicorn api.main:app --reload --host 127.0.0.1 --port 8000
```

If FastAPI is already running, stop it with `Ctrl+C` first. Keep the agent and React dashboard in their separate terminals as usual.

## Step 5 — Verify the route

Open these URLs in Chrome:

- `http://127.0.0.1:8000/api/browser-defense/status`
- `http://127.0.0.1:8000/api/browser-events`
- `http://127.0.0.1:8000/api/events`

The first response should report `enabled: true`; initially `saved_records` can be `0`.

## Step 6 — Test the extension

1. Visit a normal site you use. The extension popup should show a low score or say that no configured heuristic was triggered.
2. Click the extension icon and inspect the latest assessment.
3. To test the heuristics without visiting a harmful site, use a harmless URL pattern such as a `.test` host in a URL parser unit test; `.test` hosts are deliberately excluded from scoring in this starter. Better test the function offline by opening the extension service worker console from `chrome://extensions` and temporarily testing `assessUrl()` only if you make it available for debugging.
4. To test the heuristic logic without visiting a risky website:
   - Open `chrome://extensions`.
   - Find AEGIS-X Browser Defense and click **service worker** / **Inspect views**.
   - In the worker DevTools Console, run:

     ```javascript
     __AEGIS_X_TEST__.assessUrl("http://192.0.2.1/login")
     ```

     This uses a documentation-only IP address and only evaluates the string; it does not navigate to that URL. The expected result is a medium-level score due to the numeric IP and HTTP indicators. Heuristics are illustrative, not proof of danger.
5. To test the ingestion endpoint without using a browser, use the Swagger UI at `http://127.0.0.1:8000/docs` and submit a synthetic sample to `POST /api/browser-events` such as:

   ```json
   {
     "event_id": "BROWSER-TEST-001",
     "timestamp": "2026-10-13T00:00:00Z",
     "url": "https://example.com/",
     "hostname": "example.com",
     "risk_score": 30,
     "risk_level": "MEDIUM",
     "decision": "MONITOR",
     "reasons": ["Synthetic integration test only"],
     "extension_version": "0.1.0"
   }
   ```

6. Refresh `/api/browser-events`; the sample should appear. If `database_event_saved` is true, it should also appear in `/api/events`.
7. To test ad blocking, toggle **Basic ad/tracker rules** in the extension popup. Some pages may show fewer ad slots or tracking requests; results vary by site. If a page breaks, turn the toggle off.

## What comes next

After Phase 1 is confirmed on your machine, Phase 2 should connect browser events to the AEGIS-X decision engine and add a Browser Defense section to the React dashboard. Later phases can add (a) a vetted URL reputation feed, (b) opt-in Gmail link analysis, and (c) downloadable-file reputation checks. Do not put an API key for a reputation service inside the public Chrome extension; keep secrets on the local backend.
