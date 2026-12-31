# Analysis of a .NET Malware Loader Linked to Raspberry Robin

**Author:** Yassine Ben Amara | **Version:** 1.1, 31 December 2026

**[Read the full report (PDF)](Raspberry-Robin-Loader-Malware-Report.pdf)**

Technical analysis of `icaurkexplort_ni.dll`, a malicious .NET file that was unknown to VirusTotal before it was uploaded on 25 December 2026. It is very likely part of the Raspberry Robin infection chain. Confidence in that link is assessed at 90 to 95%, and it is not confirmed.

## Key findings

- **Persistence:** a fake Microsoft scheduled task runs the malware as SYSTEM at boot and every 41 minutes.
- **Execution:** the task uses RegAsm, a legitimate Windows tool, with the `/unregister` option.
- **Evasion:** false dates, garbled names, a locked folder, ordinary files used as cover, and Microsoft Defender exclusions.
- **Companion files:** four files, two of which look fully encrypted.
- **Related files:** a hunting rule written from this sample found 17 other files on UnpacMe, and 16 of them share its ClamAV signature.
- **Sandboxes:** no visible activity in the three runs that launched it through RegAsm.

![The scheduled task in PowerShell](images/scheduled-task.png)

## Detection over time

| Date | VirusTotal | Microsoft |
| --- | --- | --- |
| Before 25 December 2026 | Hash unknown | Hash unknown |
| 25 December, first upload | 33 of 69 | Undetected |
| 28 December | 46 of 70 | `Trojan:Win32/Wacatac.B!ml` |

![VirusTotal result on 28 December](images/virustotal-28-december.png)

[Current VirusTotal result](https://www.virustotal.com/gui/file/5c5f02d21995bcaa94b3a0ff9134cabfdac58ace5de055ccb884b22662d27e8c)

## Contents

| Path | Content |
| --- | --- |
| [Report](Raspberry-Robin-Loader-Malware-Report.pdf) | Full analysis, MITRE ATT&CK mapping, recommendations and references |
| [rules/yara](rules/yara) | One rule for this exact sample and one hunting rule for similar files |
| [rules/sigma](rules/sigma) | RegAsm launch from an unusual folder, and Defender exclusions set by policy |
| [indicators](indicators/indicators.csv) | Hashes, paths and domain in CSV format |

## Rule testing

| Files scanned with YARA 4.1.3 | Exact rule | Hunting rule |
| --- | --- | --- |
| The sample | Match | Match |
| 5,868 clean DLL files, including 3,995 .NET files | 0 matches | 0 matches |

The hunting rule was also run on UnpacMe on 31 December 2026, over the previous 12 weeks of samples:

| Result | Files |
| --- | --- |
| Same ClamAV signature as the analysed sample | 16 |
| Other malware signature | 1 |
| Files from the clean collection | 0 |

The rule targets DLLs built for RegAsm, so it is not expected to match variants built for `rundll32`.

The clean files in the first test came from a Linux analysis machine, so results on a typical Windows computer may differ. The Sigma rules are experimental and have not been tested on real logs.

## Limits

The companion files were not decrypted, and the final purpose of the malware remains unknown. The detailed analysis covers one sample from one computer. The report explains the evidence for and against the Raspberry Robin link.

## Version history

| Version | Date | Changes |
| --- | --- | --- |
| 1.0 | 29 December 2026 | First publication |
| 1.1 | 31 December 2026 | Added hunting results, a comparison with a published sample and a new Microsoft detection |

## Safety

This repository contains **no malware samples**. The domain is written as `3z[.]nu` so that it cannot be opened by accident.

## Credits

This work builds on published research by Red Canary, Microsoft, TEHTRIS, Zscaler, Silent Push and MITRE. Full references are at the end of the report.
