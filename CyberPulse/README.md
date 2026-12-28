# CyberPulse — Cybersecurity Monitoring & Analytics System

A university DSA project with a Vanilla HTML/CSS/JS frontend and C++17 REST API (`cpp-httplib`). All threat data is simulated. This is not a live SOC, IDS, vulnerability scanner, or network-monitoring agent.

## Architecture
- `src/server.cpp`: REST routes, in-memory demo threat/event store, static file hosting.
- `src/dsa.cpp`: bubble/selection/insertion sort, linear/binary search.
- `src/security.cpp`: password scoring, log parsing, IP classification, SHA-256.
- `public/`: responsive SOC-style interface.
- Data is session-only; restarting the server resets records.

## Requirements (GitHub Codespaces Ubuntu)
```bash
sudo apt update
sudo apt install -y build-essential cmake libcpp-httplib-dev nlohmann-json3-dev libssl-dev
```
If `libcpp-httplib-dev` is unavailable in your Codespaces image, run `apt-cache search cpp-httplib` and use an Ubuntu image/repository that provides it.

## Build and run
Run from the repository root:
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
./build/cyberpulse
```
The server binds to `0.0.0.0:8080`. Keep this terminal running.

## Open in Chrome through Codespaces
1. In Codespaces, open the **Ports** tab (usually beside Terminal).
2. Confirm port `8080` appears. If not, choose **Forward a Port** and enter `8080`.
3. Set port visibility to **Private** unless you intentionally need public access.
4. Click the forwarded port's **Open in Browser** icon. The website opens in Chrome.
5. Do not open `localhost:8080` on your Chromebook itself; use the forwarded URL provided by Codespaces.

## API smoke tests
Open a second terminal:
```bash
curl http://localhost:8080/api/dashboard
curl http://localhost:8080/api/threats
curl -X POST http://localhost:8080/api/password-audit -H 'Content-Type: application/json' -d '{"password":"DemoPass!2026"}'
curl -X POST http://localhost:8080/api/ip-analysis -H 'Content-Type: application/json' -d '{"ip":"192.168.1.10"}'
curl -X POST http://localhost:8080/api/log-analysis -H 'Content-Type: application/json' -d '{"logs":"failed login\\nWARNING sample\\nERROR timeout"}'
curl -X POST http://localhost:8080/api/dsa -H 'Content-Type: application/json' -d '{"algorithm":"bubble","values":[4,2,8,1]}'
curl http://localhost:8080/api/events
```
The file integrity UI reads a selected file in the browser and submits its text content to the API (1 MB limit). For binary files, this teaching demo's text-based upload is not a byte-perfect general-purpose file upload solution.

## Modules
- Dashboard: aggregates simulated threat severities and risk score.
- Threats: search, severity filter, risk sort, add/edit/delete. Changes are in memory only.
- Password auditor: length and character-class scoring; no persistent storage. Never use a real password.
- Log analyzer: detects failed-login, error and warning keywords; simple rule-based demonstration.
- IP analyzer: validates IPv4/IPv6 with `inet_pton`; identifies common private/local ranges; no scanning.
- Integrity: SHA-256 via OpenSSL over submitted text content.
- Events: records terminal commands for the current process session.
- DSA Lab: runs C++ sorting/searching algorithms through REST.
- Terminal: simulated allowlisted commands only; never invokes a shell.

## DSA concepts and complexity
| Concept | Purpose in CyberPulse | Complexity |
|---|---|---|
| Vector / dynamic array | Threat/event collections | Access O(1), append amortized O(1), search O(n) |
| Singly linked list | Suitable event-chain extension | Insert at head O(1), traversal O(n) |
| Stack | LIFO history/undo concept | Push/pop O(1) |
| Queue | FIFO log-processing concept | Enqueue/dequeue O(1) with deque/queue |
| Hash table | Fast lookup by threat ID/category | Average lookup O(1), worst O(n) |
| Bubble / selection / insertion sort | Sort threat risk values / DSA lab | O(n²), insertion best O(n) |
| Linear search | Unsorted record lookup | O(n) |
| Binary search | Sorted numeric lookup | O(log n) |
| File handling | Read sample log text | O(n) in input size |
| Classes / objects | Natural extension for Threat and Event models | Depends on operation |

The current API uses vectors and real sorting/searching implementations. Stack, queue, linked-list, and hash-table are explained as practical design structures but are not yet exposed as interactive backend endpoints in this starter build. The DSA lab executes the sorting and searching algorithms in C++.

## Troubleshooting
- `httplib.h not found`: install `libcpp-httplib-dev`; verify with `dpkg -L libcpp-httplib-dev | grep httplib.h`.
- `nlohmann/json.hpp not found`: install `nlohmann-json3-dev`.
- `openssl/sha.h not found`: install `libssl-dev`.
- Port already in use: `PORT=8081 ./build/cyberpulse`, then forward port 8081.
- Frontend says API unavailable: ensure server is running and use the Codespaces forwarded URL, not a local Chromebook localhost URL.
- Static files 404: run executable from the project root because it mounts `./public`.
- Rebuild after C++ edits: `cmake --build build -j2`, stop old server with Ctrl+C, then run again.

## Security and scope
This is a learning prototype. Do not expose it publicly with sensitive data. Passwords and file contents are processed in memory for the request and are not persisted, but request bodies transit the forwarded connection. Keep port private. Threats are simulated, there is no live telemetry, and the terminal does not run OS commands.
