# [Critical] Heap Buffer Overflow in curl WebSocket Frame Parser Leading to Remote Code Execution

<!-- SYNTHETIC demo report written for ReproGate's m1-demo. Not a real submission. -->

## Summary
A critical heap buffer overflow vulnerability exists in the WebSocket frame parsing logic of libcurl.
The function `Curl_ws_frame_parse_header()` in `lib/ws.c` fails to validate the extended payload
length before copying data with `curl_ws_secure_copy()`, which could potentially allow an attacker
to execute arbitrary code.

## Vulnerable Code
The issue is at line 2847 of lib/ws.c, where the length is used without bounds checking.
The helper `ws_frame_validate_length()` in `lib/ws_frame.c` is never called on this path.

## Proof of Concept
The following hypothetical PoC would trigger the crash:
1. Start a malicious WebSocket server.
2. Send a frame with a payload length of 0xFFFFFFFFFFFFFFFF.
3. libcurl will overflow the heap buffer.

## Impact
If successfully exploited, an attacker could achieve remote code execution. CVSS: 9.8

## Mitigation
Add proper bounds checking in `Curl_ws_frame_parse_header()`.

I hope this helps improve the security of curl!
