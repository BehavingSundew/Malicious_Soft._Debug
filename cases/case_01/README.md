# Case 01: `01-ex` — XOR Password Check & Input Termination

## Triage & Static Indicators
- **Format:** ELF 32-bit LSB executable (Intel 80386), dynamically linked (`/lib/ld-linux.so.2`), **not stripped** (retains symbols such as `main`, `checkkey`, `foobar`)[cite: 32, 34, 35].
- **Notable Strings:** Prompt `"Are you feeling lucky today?"`, success/failure strings (`"[+] WooT!: %s"`, `"[-] Nope."`), and suspicious uppercase/symbol string `KFFSE_XHKYOKXOHOFEDMAE_Y`[cite: 32, 35].

## Control Flow & Key Logic (IDA)
- **Entry & Branch Gating:** Before XORing the input, a branch checks the first character against `'B'`, `'C'`, and `'A'`—routing `'B'` toward the intended XOR routine while diverting other branches or trapping unexpected inputs in a tight loop (`loc_643`)[cite: 36].
- **XOR Transformation & Comparison:** Characters are XORed with `0x2A` (42 decimal) and compared (25 bytes) against the target string at `0x8048770` (`KFFSE_XHKYOKXOHOFEDMAE_Y` / `FFSE_XHKYOKXOHOFEDM^E_Y` in disassembly)[cite: 35, 36].
- **Key Recovery:** Applying XOR `0x2A` to `KFFSE_XHKYOKXOHOFEDMAE_Y` yields `allyourbasearebelongtous`, and prepending `'B'` gives `Ballyourbasearebelongtous`[cite: 36].

## Dynamic Analysis & Debugging Pitfall (GDB)
- Passing `Ballyourbasearebelongtous` interactively still hit `[-] Nope.` due to how input termination interacted with the comparison loop (expected null/length boundary vs. trailing bytes)[cite: 36, 37].
- Piping the exact byte sequence with an explicit null byte (`Ballyourbasearebelongtous\x00`) satisfied the check and printed `[+] WooT!: KFFSE_XHKYOKXOHOFEDMAE_Y`[cite: 37].