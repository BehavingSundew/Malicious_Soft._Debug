# Reverse Engineering & Binary Analysis Case Studies

Structured static and dynamic analysis of 32-bit x86 ELF reverse-engineering challenges, covering XOR deobfuscation, runtime self-unpacking (`mprotect`), `.init_array` constructors, anti-VM/anti-debugging defenses, and GDB memory/register inspection.

> **Safety & Scope Note:** Live malware binaries or exploit payloads are stored in this repository. All writeups focus on reverse-engineering mechanics, control flow, and debugging techniques in isolated analysis environments.

## Analyzed Binaries

| Case | Target Type | Key Techniques Observed | Analysis Tools |
| :--- | :--- | :--- | :--- |
| [01 — `01-ex`](cases/case_01/README.md) | 32-bit x86 ELF (unstripped) | Single-byte XOR (`0x2A`) check, first-char branch guard (`'B'`), null-terminator input pitfall | `file`, `strings`, IDA, GDB |
| [02 — `02-ex`](cases/case_02/README.md) | 32-bit x86 ELF (unstripped) | Runtime unpacking via `mprotect` (`PROT_WRITE`/`PROT_EXEC` → `PROT_EXEC`) & `memcpy`, double/rolling XOR, `.init_array` anti-VM (`popen`) & anti-debug (`fork`/`ptrace`), 10-char key recovery | `file`, `strings`, IDA, GDB |

## Workflow & Tooling
- **Triage & Strings:** `file` for architecture/linking/symbol checks; `strings` for readable indicators, symbols, and suspicious literals.
- **Static Analysis:** Disassembly and control-flow inspection in **IDA** (`_start`, `main`, `.init_array`, `unpack`, `check`, and unpacked `func_to_pack`).
- **Dynamic Analysis & Debugging:** Breakpoints, register/memory inspection, fork handling (`follow-fork-mode`, `detach-on-fork`), and live XOR evaluation in **GDB**.

## Repository Structure
- `cases/` — Individual executable binaries and supporting case studies
- `docs/` — Complete report pdf(s)