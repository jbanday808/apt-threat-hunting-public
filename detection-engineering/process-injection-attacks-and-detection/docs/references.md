# Sources and coverage

## Training material

- HTB Academy module: **Process Injection Attacks and Detection**, user-provided excerpts, progress display and module completion screen (January 1, 2027 HST).
- Course sections represented by supplied text: 1–2, 4–30. Section 3 (Detections Primer) was represented by the course table of contents, not its complete text; the cheat sheet gives a general defensive overview. Section 31 was completed; its defensive workflow and sanitized findings are documented separately.
- Lab evidence: user-provided reflective-loader decompiler excerpt, screenshots, Get-InjectedThread output, Sysmon process and DNS event summaries, file creation observations, and completion confirmation. The repository contains original explanations and sanitized observations, not reproduced course lessons, assessment secrets or code samples.

## Primary sources

- [MITRE ATT&CK Process Injection (T1055)](https://attack.mitre.org/techniques/T1055/)
- [MITRE ATT&CK Reflective Code Loading (T1620)](https://attack.mitre.org/techniques/T1620/)
- [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Windows API documentation](https://learn.microsoft.com/windows/win32/api/)
- [Microsoft Event Tracing](https://learn.microsoft.com/windows/win32/etw/event-tracing-portal)
- [Microsoft WinDbg user-mode guide](https://learn.microsoft.com/windows-hardware/drivers/debugger/getting-started-with-windbg)
- [Ghidra beginner guide](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html)
- [x64dbg breakpoint documentation](https://help.x64dbg.com/en/latest/commands/breakpoint-control/SetBPX.html)

The material is intended for defensive study, analysis and evidence documentation in authorized environments. Actual event coverage depends on collection settings, provider access, tool version, and host circumstances.
