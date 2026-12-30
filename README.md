# shield — Local Context Leak Firewall

*[Türkçe dokümantasyon](README.tr.md)*

A **zero-dependency, deterministic, and reversible** CLI tool that lets developers and security researchers sanitize logs, configs, `nmap`/Burp outputs, and error dumps before sending them to AI tools (ChatGPT, Claude, Gemini, etc.) — and restore the real values locally when the AI responds.

Built strictly with the Python standard library. No network calls, no LLMs, no data leaves your machine.

---

## Before → Masked (sent to AI) → Unmasked (local)

**1. Before (raw log / HTTP dump):**
```text
GET /api/v1/profile HTTP/1.1
Host: api.example.com
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
Cookie: session=abc123; theme=dark
Source IP: 203.0.113.10 (repeat: 203.0.113.10), local: 127.0.0.1
Contact: admin@example.com
```

**2. Masked (after `shield mask` — safe to paste into AI):**
```text
GET /api/v1/profile HTTP/1.1
Host: api.example.com
Authorization: Bearer <AUTH_1>
Cookie: <COOKIE_1>
Source IP: <IP_1> (repeat: <IP_1>), local: 127.0.0.1
Contact: <EMAIL_1>
```

**3. Unmasked (after `shield unmask` — restored locally):**
```text
The requests from 203.0.113.10 by admin@example.com are returning 401
with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9....
```

---

## Installation (Optional)

Requires Python 3.9+ and zero third-party packages:

```bash
pip install -e .
```

You can also run it without installing via `python -m shield`.

---

## Usage

### Clipboard (`--clip`) — recommended daily workflow
```bash
# Mask clipboard text and write the sanitized version back to the clipboard
shield mask --clip

# Restore placeholders from the AI reply in your clipboard
shield unmask --clip

# Delete the local mapping file when finished
shield clear
```
> Uses native OS tools with zero external Python dependencies: PowerShell (`Get-Clipboard`/`Set-Clipboard`) on Windows, `pbpaste`/`pbcopy` on macOS, and `wl-clipboard`, `xclip`, or `xsel` on Linux. `--clip` cannot be combined with `-i` or `-o`.

### Files
```bash
# Mask (creates/updates .shield_map.json locally)
shield mask -i log.txt -o masked.txt

# Restore placeholders in the AI response
shield unmask -i ai_reply.txt -o restored.txt

# Remove the local mapping file
shield clear
```

### `stdin` / `stdout` (pipes)
```bash
shield mask < log.txt > masked.txt
shield unmask < ai_reply.txt > restored.txt
```

### Custom mapping file path
```bash
shield mask -i log.txt --map /tmp/session.shield_map.json
shield unmask -i ai_reply.txt --map /tmp/session.shield_map.json
shield clear --map /tmp/session.shield_map.json
```

---

## Supported Secret Types

Rules run in priority order from most specific to most general:

| Rule | Example | Output |
|---|---|---|
| `Authorization` / `Proxy-Authorization` | `Authorization: Bearer ...` | `Authorization: Bearer <AUTH_1>` |
| `Cookie` / `Set-Cookie` | `Cookie: session=...` | `Cookie: <COOKIE_1>` |
| `JWT` | `eyJ... . ... . ...` | `<JWT_1>` |
| Known API key / token prefixes | `sk-...`, `sk-ant-...`, `ghp_...`, `AKIA...`, `AIza...`, `xoxb-...`, `sk_live_...` | `<TOKEN_1>` |
| Email | `admin@example.com` | `<EMAIL_1>` |
| IPv4 / IPv6 | `203.0.113.10`, `2001:db8::1` | `<IP_1>`, `<IP_2>` |

- IPv4 and IPv6 matches are validated using Python's built-in `ipaddress` module, skipping invalid values.
- Loopback (`127.0.0.1`, `::1`) and unspecified (`0.0.0.0`, `::`) addresses are intentionally left untouched so local debugging context stays intact.
- Header names (and auth schemes like `Bearer`, `Basic`, `Token`, `Digest`) are preserved so the AI understands the structure without seeing the secret.
- The same secret always maps to the same placeholder within a session.
- `unmask` uses a single-pass, longest-first regex so `<IP_1>` never corrupts `<IP_10>`.
- Re-running `mask` on already-masked text is idempotent for existing placeholders.

---

## Security Model

- **Zero network / zero LLM:** Fully local, deterministic regex processing.
- **Atomic local writes:** `.shield_map.json` is written to a temp file in the same directory, flushed with `fsync`, and swapped into place via `os.replace`. Temp files are cleaned up on error.
- **Restrictive permissions:** On POSIX systems (Linux/macOS), the mapping file is created with `0o600` (owner read/write only).
- **Git safety:** `.gitignore` excludes `.shield_map.json` and `*.shield_map.json` by default.
- **Explicit cleanup:** `unmask` does **not** auto-delete the mapping file so you can run multiple turns with the AI. Run `shield clear` when you are done.

---

## Limitations

- **Plaintext mapping file:** `.shield_map.json` is stored as unencrypted JSON on disk (no at-rest encryption in v0.2). Treat it like a sensitive secret file and delete it with `shield clear` after your session.
- **Regex-based detection:** Pattern matching cannot catch every secret. Arbitrary passwords, custom internal token formats, private hostnames/domains, or sensitive free-form prose may slip through. Always glance at the masked output before sending it to an external service.
- **Windows file permissions:** POSIX `chmod(0o600)` semantics do not apply on Windows; file access relies on your Windows user account/folder ACLs.
- **Clipboard dependency on Linux:** Linux environments need one of `wl-clipboard`, `xclip`, or `xsel` installed to use `--clip`.
- **Single default session:** Only one default `.shield_map.json` is used unless you explicitly pass `--map`.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
