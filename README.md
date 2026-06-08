# claude-autocontinue-windows

Monitors all running Claude Code (CMD) sessions on your Windows machine. When a session is interrupted by a **rate limit**, the watchdog automatically waits until the **limit resets + 5 minutes**, then injects `continue` + Enter directly into the stuck console — fully unattended.

---

## Quick Start

1. Double-click **`start-watchdog.bat`** — a monitor window opens and begins polling. Keep it running in the background.
2. *(Optional)* Double-click **`self-test.bat`** — verifies that all mechanisms (CWD reading, injection, limit detection) work correctly on your machine.

> Run the watchdog in its **own separate window**, not inside your Claude session.
> Press `Ctrl+C` at any time to stop it.

---

## How It Works

| Step | Mechanism |
|------|-----------|
| **Discover sessions** | Enumerates all `claude.exe` processes; reads each process's working directory via the Win32 PEB; maps it to the newest session log under `~/.claude/projects/<project>/`. |
| **Detect rate limit** | When Claude Code hits a rate limit it appends a synthetic message with `"isApiErrorMessage": true` to the session log, e.g. `You've hit your limit · resets 5am (Asia/Shanghai)`. The watchdog reads the tail of each log to check for this. |
| **Confirm it's stuck** | Only counts the session as stuck if the rate-limit message is the **last activity** in the log (i.e. you haven't typed anything since). |
| **Wait** | Parses the reset time from the message and waits until **reset time + 5 minutes** (configurable safety margin). Multiple sessions with the same account limit are merged into one wait. |
| **Auto-resume** | Uses `AttachConsole` + `WriteConsoleInput` to inject `continue` + Enter **directly into the target console's input buffer** — no need to bring the window to the foreground. Works seamlessly with `--dangerously-skip-permissions`. |

The overall flow is a state machine: `IDLE → WAITING → (inject) → IDLE`, repeating indefinitely.

---

## Configuration

All tunable parameters are at the top of `claude-watchdog.ps1` in the `param(...)` block:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `PollSeconds` | `20` | How often to check for stuck sessions (seconds). |
| `SafetyMarginMinutes` | `5` | Extra minutes to wait after the reset time before injecting. |
| `ResumeText` | `continue` | The text injected into stuck sessions. |
| `FreshWindowMinutes` | `360` | Only act on limit events from within this many minutes; prevents stale history from triggering a resume. |

You can also pass parameters directly in `start-watchdog.bat`, for example:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0claude-watchdog.ps1" -ResumeText "please continue the task" -SafetyMarginMinutes 5
```

---

## Self-Test

`self-test.bat` (or `claude-watchdog.ps1 -SelfTest`) runs four checks:

1. C# native wrapper compiles and loads successfully.
2. Reads the working directory of each running `claude.exe` and maps it to its session log; reports session status.
3. Keystroke injection works — injects text into a temporary throwaway process and verifies it was received (**your Claude sessions are not touched**).
4. Rate-limit detection and reset-time parsing work correctly against a synthetic session log.

---

## Compatibility Notes

- **Classic CMD window (conhost)** — fully supported; this is the intended environment.
- **Windows Terminal / WSL** — uses a different console model (ConPTY); the keystroke injection technique does not apply and would need a different approach.
- **Monthly org limit** (`You've hit your org's monthly usage limit`) — no reset time is available, so auto-resume is impossible. The watchdog will print a red alert and wait for manual action.
- **Reset time precision** — Claude typically reports reset times to the hour (e.g. `resets 5am`). The script parses the hour, then the `+5 min` safety margin handles any imprecision. If the limit hasn't cleared by the time the injection fires, Claude will write another limit message and the watchdog will queue another wait cycle automatically.
- **Keep `--dangerously-skip-permissions`** enabled so the injected `continue` executes immediately without a permission prompt.
- **Keep the watchdog window open**; it runs as the same Windows user and generally does not need administrator privileges.
- The watchdog **only injects into sessions that are genuinely stuck** on a rate limit — idle or normally running sessions are never touched.

---

## File Reference

| File | Purpose |
|------|---------|
| `claude-watchdog.ps1` | Main watchdog script (Win32 wrappers, detection logic, injection, self-test). |
| `start-watchdog.bat` | Double-click to start monitoring. |
| `self-test.bat` | Double-click to run the self-test. |
| `README.md` | This file. |

---

## Auto-Start on Login (Optional)

Once you're happy with the watchdog running manually, you can add it to Windows startup via Task Scheduler or by placing a shortcut to `start-watchdog.bat` in your `shell:startup` folder.

## License

MIT — see [LICENSE](LICENSE).
