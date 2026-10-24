# Peggle — One Powerup Shot

A small standalone console for the English Steam Peggle Deluxe 1.01 build. It finds the running `popcapgame1.exe` process, resolves four AOB signatures, and adds one available **ZenBall** or **Fireball** charge to the current player. The next ordinary shot uses the game's existing powerup path.

Both powerups are adjacent per-player `int` counters in the same `LogicMgr` run, read at the same points in a turn, so they are granted the same checked way.

## Use

Run `build/peggle_zen/PeggleZen.exe` and open a Peggle level. Wait until the ball is loaded and you can aim.

```text
[1] Give one Zen shot
[2] Give one Fireball shot
[3] Check game / rescan
[0] Exit
```

Enter `1` or `2`, return to Peggle, and fire. Each successful activation adds exactly one charge to exactly one counter; it does not toggle, freeze the value, or repeatedly apply a patch. The console reports which powerup it changed plus the previous and resulting counts. Opening or closing the console does not change the game.

This version supplies the mechanical charge. It does not reproduce the normal green-peg reward sound, floating text, or character-eye animation. It does not change an already flying ball. A charge is granted regardless of the selected master, because the game arms the shot from the counter alone.

The tool is an external x64 EXE reading the x86 game. It does not inject a DLL, call game functions, install jumps, or modify executable bytes or game files.

## Command line

```powershell
.\build\peggle_zen\PeggleZen.exe --check
.\build\peggle_zen\PeggleZen.exe --grant
.\build\peggle_zen\PeggleZen.exe --grant-fireball
.\build\peggle_zen\PeggleZen.exe --pid 1234 --check
.\build\peggle_zen\PeggleZen.exe --verify-file 'C:\path\popcapgame1.analysis.exe'
```

`--check` and `--verify-file` are read-only. `--grant` adds one ZenBall charge and `--grant-fireball` adds one Fireball charge; each performs one activation and exits. If more than one actual game process is open, select its PID explicitly. The `Peggle.exe` launcher is rejected.

## If resolution suddenly fails

`Zen shot consumer AOB not found` from a process that worked before usually means the running
game carries leftover `0xCC` bytes from a debugger that attached and detached without restoring
them: a software breakpoint overwrites the first byte of an instruction the signature matches.
Comparing the mapped image against the recovered analysis EXE shows exactly which bytes differ.
Restart Peggle. This tool never writes to executable memory, so it does not repair them.

## AOB resolution

Each pattern must occur exactly once in readable executable memory belonging to the main game module. There is no fixed-address fallback. Wildcards cover the global address and relative branch/call displacements; fixed field offsets restrict support to the inspected layout.

| Purpose | Pattern | Decoded operands |
| --- | --- | --- |
| Board getter | `A1 ?? ?? ?? ?? 8B 80 B8 07 00 00 C3` | Absolute app-global slot at match + 1; App → Board displacement at + 7 |
| Object layout | `8B 87 B8 07 00 00 3B C3 74 ?? 8B 80 54 01 00 00 83 78 04 05` | Independent App → Board displacement at + 2; Board → Logic at + 12 |
| Zen shot consumer | `8B 96 28 01 00 00 88 86 A9 00 00 00 39 9C 96 0C 02 00 00 0F 8E ?? ?? ?? ?? 6A 0A 8B CE E8 ?? ?? ?? ??` | Current-player displacement at + 2; ZenBall-counter displacement at + 15 |
| Powerup status | `8B 86 28 01 00 00 83 BC 86 ?? ?? ?? ?? 00 7E 0E 6A 07 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 5E C3 83 BC 86 ?? ?? ?? ?? 00 7E 0E 6A 08 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 5E C3` | Current-player displacement at + 2; ZenBall displacement at + 9 with its name literal at + 19; Fireball displacement at + 33 with its name literal at + 43 |

The `LogicMgr` status-text method tests both counters back to back and pushes a name literal for
each, so one match decodes both displacements and also proves which counter is which: the tool
reads the two pointed-at strings and requires them to spell `ZenBall` and `Fireball`. Resolution
refuses otherwise, so a build that moved either member cannot be written to by mistake.

The resulting counters are `LogicMgr + countOffset + 4 * player` and
`LogicMgr + fireOffset + 4 * player`. One activation targets exactly one of them. Module-relative vtable identities and object back-links validate the App, Board, LogicMgr, Gun, and loaded Ball. The player index must be 0 or 1, the count must be 0–998, game state must be 1, and the ball must be held with no queued fire flags or timer.

The grant briefly suspends each thread once, verifies ownership and a stable thread list, rechecks the AOB bytes and objects, then uses `ProcessMemorySession` for a verified four-byte write to already-writable non-executable data. The RAII guard balances only this tool's suspends on success or failure. Console-close handling lets that guard resume the game before normal shutdown. Read-only scans do not suspend the game.

## Build and verification

```powershell
.\tools\peggle_zen\build.ps1
```

Requires Visual Studio 2022 C++ tools. The build uses the static MSVC runtime and produces the console plus its focused core tests. It does not rebuild DisasmStudio.

- 28 focused tests cover AOB uniqueness, relocated operands, partial reads, object and player identity, readiness, the two powerup name literals, the wildcarded counter displacements, and exact one-charge plans for either powerup.
- File verification on 2026-09-12 found one match for each of the four patterns in the recovered analysis EXE: board getter `0x404C80`, object layout `0x4B06AE`, Zen consumer `0x46D891`, powerup status `0x4483C5`, decoding ZenBall `+0x20C` and Fireball `+0x234` with both literals reading back as `ZenBall` and `Fireball`.
- Live verification on 2026-09-09 resolved the original three AOBs, admitted an aiming state with a held ball, and changed the current player's ZenBall count from 0 to 1 with read-back verification.
- Live resolution of the powerup signature was confirmed read-only on 2026-09-12 against a running `popcapgame1.exe`: one match at `0x4483C5`, decoded `+0x128` / `+0x20C` / `+0x234`, both literals read back out of the process, and the App/Board/LogicMgr chain resolving the two counters to distinct live addresses `0x28` apart.
- A granted Fireball charge has not yet been fired in-game. The write path, readiness gate, and thread handling are the same code as the verified ZenBall grant; only the target displacement differs.

Build/test and live verification logs are in `build/peggle_zen/`.
