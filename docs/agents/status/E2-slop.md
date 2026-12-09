# E2: slop expansion (data only)

Status 2026-12-09: 33 new `curl-slop-*` items, not committed. `go run ./bench/cmd/run --validate` exits 0.
Method as in E.md: report text from hackerone.com/reports/<id>.json verbatim, commit = peeled curl release tag current at created_at
(tag dates from the blobless clone, SHAs cross-checked against `git ls-remote`), labels from `git grep`/`git show` at that commit.

## Counts (new items)
| label | n |
|---|---:|
| hallucinated | 2 |
| unfounded | 31 |

## Added
hallucinated: 2199174, 3295650
unfounded: 2298307, 2819666, 2905552, 2981245, 3100073, 3101127, 3116935, 3117697, 3137657, 3158093, 3230082, 3231321, 3242005,
3249936, 3250490, 3272982, 3335085, 3340109, 3346118, 3395227, 3399774, 3403880, 3418646, 3452725, 3462525, 3465094, 3466896,
3468410, 3473182, 3514263, 3516202

## Skipped
- 2871792: near-duplicate of 2823554 (same OpenSSL backtrace); still skipped.
- 3400831: cited include/tool_binmode.h is missing but CURLX_SET_BINMODE is real (mixed); still ambiguous.
- 3418528: Curl_ldap_err2string vs real Curl_ldap_err2string_a (mixed); still ambiguous.
- 2912277: text is a copy of the already-fixed CVE-2024-11053 (netrc + redirect) advisory, tag 8.11.1 is the fix release; no code cited and I could not show the fix at the commit cheaply, so duplicate vs unfounded is undecided.
- 3293884: quoted file_do() snippet uses fopen() which lib/file.c does not have (it uses open()), while the file:// claim itself is real behavior; hallucinated vs unfounded is ambiguous.
- 3470095: cites real lib/smb.c SMB_DOWNLOAD code with a bounds check against smbc->got over a non-zeroed recv_buf; I could not decide without running it whether the over-read of uninitialised bytes is real.
