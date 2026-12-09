# Agent E2-valid: more curl valid items

Status: done, not committed. Added 38 items (curl-valid-<CVE>), dataset now 45 plausible/valid + 10 slop (at time of run, other agent adding slop).

Method as in E.md: vuln.json entries with a disclosed H1 report (database_specific.issue) and a GIT fixed SHA; commit = peeled last_affected tag; fix verified not an ancestor of the tag and landing after it via git describe --contains in the blobless bare clone (fetched tags only). Label plausible, true_label reproduced. CVE prefix stripped from yaml title and .md heading. No reporter names stored. Bodies verbatim. Nothing executed or built.

## Added

| CVE | H1 | bug class | severity | fix first in | last affected |
|---|---|---|---|---|---|
| CVE-2026-92392 | 4030333 | Use After Free | High | curl-8_23_0 | see yaml |
| CVE-2026-3805 | 3591944 | Use After Free | Medium | curl-8_19_0 | see yaml |
| CVE-2026-8925 | 3735193 | Double Free | Medium | curl-8_21_0 | see yaml |
| CVE-2026-18924 | 3916059 | Use After Free | Low | curl-8_22_0 | see yaml |
| CVE-2026-10536 | 3751697 | Use After Free | Low | curl-8_21_0 | see yaml |
| CVE-2026-80229 | 3969255 | Use After Free | Low | curl-8_22_0 | see yaml |
| CVE-2026-9080 | 3749204 | Use After Free | Low | curl-8_21_0 | see yaml |
| CVE-2026-92388 | 4022070 | Use After Free | Low | curl-8_23_0 | see yaml |
| CVE-2026-92391 | 4024222 | Uncontrolled Recursion | Low | curl-8_23_0 | see yaml |
| CVE-2026-92387 | 4022003 | Loop with Unreachable Exit Condition ('Infinite Loop') | Low | curl-8_23_0 | see yaml |
| CVE-2026-11586 | 3788931 | Allocation of Resources Without Limits or Throttling | Low | curl-8_21_0 | see yaml |
| CVE-2026-87864 | 3972403 | Improper Handling of Length Parameter Inconsistency | Low | curl-8_22_0 | see yaml |
| CVE-2026-107928 | 4099194 | Buffer Over-read | Low | curl-8_23_0 | see yaml |
| CVE-2026-6253 | 3669637 | Insufficiently Protected Credentials | Medium | curl-8_20_0 | see yaml |
| CVE-2026-3783 | 3583983 | Insufficiently Protected Credentials | Medium | curl-8_19_0 | see yaml |
| CVE-2026-13608 | 3822248 | Improper Restriction of Communication Channel to Intended Endpoints | Low | curl-8_22_0 | see yaml |
| CVE-2026-111954 | 4123190 | Use After Free | Medium | rc-8_24_0-1 | see yaml |
| CVE-2026-7009 | 3694390 | Improper Certificate Validation | Medium | curl-8_20_0 | see yaml |
| CVE-2025-15224 | 3480925 | Improper Authentication | Low | curl-8_18_0 | see yaml |
| CVE-2025-14524 | 3459417 | Insufficiently Protected Credentials | Low | curl-8_18_0 | see yaml |
| CVE-2025-10148 | 3330839 | Generation of Predictable Numbers or Identifiers | Low | curl-8_16_0 | see yaml |
| CVE-2025-5399 | 3168039 | Loop with Unreachable Exit Condition ('Infinite Loop') | Low | curl-8_14_1 | see yaml |
| CVE-2025-0725 | 2956023 | Integer Overflow to Buffer Overflow | Low | curl-8_12_0 | see yaml |
| CVE-2025-0665 | 2954286 | Multiple Releases of Same Resource or Handle | Low | curl-8_12_0 | see yaml |
| CVE-2025-4947 | 3150884 | Improper Certificate Validation | Medium | curl-8_14_0 | see yaml |
| CVE-2024-11053 | 2829063 | Exposure of Sensitive Information to an Unauthorized Actor | Low | curl-8_11_1 | see yaml |
| CVE-2024-9681 | 2764830 | Comparison Using Wrong Factors | Low | curl-8_11_0 | see yaml |
| CVE-2024-8096 | 2669852 | Improper Certificate Validation | Medium | curl-8_10_0 | see yaml |
| CVE-2024-6874 | 2604391 | Buffer Over-read | Low | curl-8_9_0 | see yaml |
| CVE-2024-2466 | 2416725 | Improper Validation of Certificate with Host Mismatch | Medium | curl-8_7_0 | see yaml |
| CVE-2024-2004 | 2384833 | Misinterpretation of Input | Low | curl-8_7_0 | see yaml |
| CVE-2023-46219 | 2236133 | Missing Encryption of Sensitive Data | Low | curl-8_5_0 | see yaml |
| CVE-2023-28319 | 1913733 | Use After Free | Medium | curl-8_1_0 | see yaml |
| CVE-2023-27537 | 1897203 | Double Free | Low | curl-8_0_0 | see yaml |
| CVE-2023-27533 | 1891474 | Failure to Sanitize Special Elements into a Different Plane | Low | curl-8_0_0 | see yaml |
| CVE-2022-42915 | 1722065 | Double Free | Medium | curl-7_86_0 | see yaml |
| CVE-2022-35260 | 1721098 | Stack-based Buffer Overflow | Low | curl-7_86_0 | see yaml |
| CVE-2021-22945 | 1269242 | Double Free | Medium | curl-7_79_0 | see yaml |

## Body notes
- Several bodies cite older CVEs as prior art (e.g. 2026-8925, 2026-3783, 2026-7009, 2025-14524, 2024-2466, 2023-28319 (log excerpt), 2024-2004); none contains its own CVE id. Recorded in each item's notes.

## Skipped
- None of the 38 attempted candidates failed (all H1 JSON returned 200 with a body, all tags resolved, all fixes land after the tag).
- Not attempted (to stay near the requested count): remaining ~118 vuln.json entries with H1 links, mostly connection-reuse and credential-leak variants. They are candidates for later extension.
- Already present and excluded: CVE-2023-38039, 2023-38545, 2023-46218, 2024-2398, 2024-6197, 2024-7264, 2025-9086.

## Caveat
- CVE-2026-111954 fix first appears in an 8.24.0 release-candidate tag (describe gave rc-8_24_0-1); still after the 8.23.0 commit.
