# Case 02: `02-ex` — Runtime Unpacking & Anti-Analysis Defenses

## Triage & Static Indicators
- **Format:** ELF 32-bit LSB executable (Intel 80386), dynamically linked, **not stripped** (`unpack`, `check`, `func_to_pack` visible in symbols)[cite: 40, 41].
- **Anti-Analysis Strings & APIs:** Strings like `"[-] No vm please ;)"` and `"[-] You fool, nobody debug me!!!"`, alongside `ptrace`, `popen`, `getppid`, `fgetc`, `mprotect`, `fork`, `wait`, and `sleep`[cite: 40, 41].

## Static Analysis (IDA)
- **Pre-`main` Constructor (`.init_array`):** `check` is registered in `.init_array`, running before `main()`[cite: 43, 50]. It decodes a 51-byte command via XOR `0x75`, runs it with `popen(..., "r")`, inspects output via `fgetc` for VM/hypervisor indicators (`[-] No vm please ;)`), and uses `fork` + `wait` + `getppid` + `ptrace` to detect debuggers (`[-] You fool, nobody debug me!!!`)[cite: 41, 47, 48, 49, 50].
- **Argument Gate in `main`:** Requires `argc > 1` and a 10-character argument (`cmp eax, 0Ah`) before calling `func_to_pack`[cite: 43, 44].
- **Runtime Unpacking (`unpack`):** Uses `mprotect` to enable memory modification, builds an 18-byte key on the stack, allocates `0xAA` (170) bytes via `calloc`, decrypts `func_to_pack` (from `0x080486E2`) using a `0x90` XOR plus a rolling modulus key over the 18-byte buffer, copies it back with `memcpy`, and restores protection with `mprotect` (`4`)[cite: 45, 46, 47].

## Dynamic Analysis & Key Extraction (GDB)
- **Bypassing Anti-VM & Anti-Debug:** Inspected the decoded `popen` command (`lscpu ... grep 'Hypervisor' ...`)[cite: 51], configured GDB fork behavior (`set follow-fork-mode parent`, `set detach-on-fork on`), and stepped past anti-debug/loop checks (`edi` / `esi` and `wait` handling) until `unpack` completed[cite: 51, 52].
- **Recovering the 10-Character Password:** Set a breakpoint at the comparison instruction inside the unpacked `func_to_pack` (`*0x080486e2+0x6c` offset) and evaluated `(char)($al ^ *(unsigned char*)($ebp-0x11))` across the 10 loop iterations to recover `T)e#l8GDt!`, which triggered `[+] Good job! ;)` on execution[cite: 52].