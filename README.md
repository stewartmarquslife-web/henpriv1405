# Root-only PoC (PS4 14.05) - MERIDIAN v157 loader

This directory contains the root-only chain used for the disclosure evidence. **HEN/GoldHEN are not included.** The HEN shellcode module is an inert stub; do not pass `hen=1`.

## Files

- `index.html` — MERIDIAN v157 loader (one button, static stage checklist, automatic session freshness) and stage implementation.
- `meridian/meridian1405.js` — env, persistent pivot, root flow, sys585 reporting.
- `meridian/fonts/test.ttf` — font asset used by the Stage 7 remote face.
- `fuzz/routeoob1405.js` — route OOB / KQ / KARW / repair / jailbreak / root verification (oob106).
- `fuzz/hen1405_sc.js` — inert stub replacing the HEN ring-0 shellcode (HEN not in scope).
- `serve.py` — static host with `/result` beacon logging and `/hang` bfcache helper.

## Validated version

- **v157** is the final loader; the 20:23:41 root run (`mxyz315m-q65gno7ws4`) succeeded with `uid=0 euid=0 pid=66`, `sandbox585=0`, and `NOT sandboxed at sys585`.
- Earlier root evidence: env153 at 19:39 (`mxyxhlz3`, pid=68) and env154 at 19:47 (`mxyxsxd1`, pid=73, live `sb585=0`).
- The earlier v155 live-update loader was **not** as stable (3/22 chain-done, 0/3 root, two WebProcess App Crashes); it is superseded by v157.

## Host setup

1. Use a Windows/Linux host on the same LAN as the PS4.
2. From this directory run:
   ```text
   python serve.py
   ```
   It serves port 8080, logs `/result` beacons to `results.log`, and request lines to `access.log` (generated locally; not part of the package).
3. On the PS4 browser open:
   ```text
   http://<host-ip>:8080/index.html?v=157
   ```
   Use the host's real LAN IP. The two TEST-NET addresses in the source are sanitization placeholders and are not used when the page is loaded via its real origin.

## Loader behavior (v157)

- The only control is `ROOT (uid=0) // LOAD`; one click runs up to three chain trials.
- **The loader is static during the run.** No animations, no live DOM updates. Rows remain gray/loading until a terminal result; then loaded stages are green (`[x]`), failed stages red (`[!]`), and unfilled stages gray (`[ ]`). Header: `READY` -> `LOADING` -> `LOADED` or `FAILED` (or `CHECK`/`LOCKED`).
- No technical notes or diagnostic details are shown on the page. Raw reports go to the host `results.log`.
- Freshness is checked automatically on load: a new browser session clears stale locks and enables the button; a reused session stays `LOCKED` and asks for a full browser close/reopen. There is no manual clear button.

## Run

1. Cold boot the console; fully close and reopen the browser.
2. Open the URL above (`?v=157`).
3. The page auto-checks the session. It should show `READY` / `Fresh session.` and an enabled `ROOT (uid=0) // LOAD` button. If it shows `LOCKED`, fully close/reopen the browser.
4. Press `ROOT (uid=0) // LOAD`. One click runs up to three chain trials.
5. Watch `results.log` on the host. Expected root markers include:
   ```text
   CHAIN-DONE ... (7 live 3264-AB graphs)
   OOB KQ KARW R/W ok=1
   OOB KQ REPAIR ok=1
   OOB JAILBREAK ok=1 ... uid=0
   OOB SYS585 sandboxed=0 raw=0 sys253=0
   OOB ROOT uid=0 euid=0 pid=<pid> sb585=0 ... jail=1 kqClosed=1 ok=1
   ROOT OK ... sandbox585=0 ... (NOT sandboxed at sys585)
   ```
6. On the loader, success ends green (`LOADED`, all eight rows `[x]`); failure turns the relevant row red (`[!]`) and the header `FAILED`.
7. After root or a stopped group, fully close/reopen the browser before another group. A new browser session auto-clears stale locks; there is no clear button.

## Live sys585 result

Confirmed 0 in the 19:47 env154 run (`sb585=0`) and the 20:23 v157 run (`OOB SYS585 sandboxed=0 raw=0 sys253=0`, `ROOT OK ... sandbox585=0 ... (NOT sandboxed at sys585)`). sys585 is `is_in_sandbox` (`fd_rdir != rootvnode`); sys253 is a capability-bit extractor mislabeled in the libkernel name table and is not the sandbox test.

## Safety and scope

- Use only on a console you own or are authorised to test.
- This is a research PoC for responsible disclosure; do not distribute it publicly before coordination.
- HEN/GoldHEN are out of scope; HEN loaders/payloads are not included and the HEN shellcode module is a stub.
- The chain is stochastic and requires a fresh browser process per group. Fully close/reopen the browser; do not open a second tab into a dirty browser process. Freshness is session-scoped (sessionStorage).
- Do not use the superseded v155 live-update loader.
