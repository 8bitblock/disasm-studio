# Peggle Deluxe trainer for AOB Forge

A trainer menu for the **English Steam Peggle Deluxe 1.01** (`popcapgame1.exe`), built on AOB Forge 1.4. It uses AOB Forge's menu features: categories, descriptions, toggles, Run buttons, choice and amount controls, frozen values, live watches, automatic attachment, and shortcuts that work while Peggle has focus. It supersedes the single-purpose `tools/peggle_zen` console for everyday use; that console is unchanged.

## Use

- **Ready to run:** `build/peggle_aobforge/Peggle Deluxe Trainer/AobTrainer.exe` (keep `trainer.json` beside it). Start Peggle, then the trainer; it attaches automatically.
- **Edit in AOB Forge:** open `peggle-trainer.json` with *Open project* in `AobForge.exe`, then attach to `popcapgame1.exe`. *Export trainer* makes a shareable copy.

Actions and watches need a level to be open. Nothing changes the game until you switch a feature on or press Run.

## Features

| Category | Feature | Type | Key | How it works |
| --- | --- | --- | --- | --- |
| Balls & shots | Infinite balls | Toggle | F1 | The shot-start call `IncNumBalls(-1, 0, true)` at `0046AD8C` becomes `add esp,0Ch` (the callee is `ret 0Ch`). Balls you win still count. |
| Balls & shots | Free ball every shot | Toggle | F2 | `IncShotScore` (`0046E740`) awards a free ball when the shot score crosses 25,000 / 75,000 / 125,000. The first threshold becomes 1, so the first scoring hit of each shot crosses it. |
| Balls & shots | Add balls | Action | F3 | Adds to `LogicMgr+17C[player]`. |
| Powerups | Powerups never run out | Toggle | F4 | `ActivatePowerups` (`00461560`) runs each turn and decrements every power counter `LogicMgr+1D4+8*type+4*player`, then Triple Score (`+58`) and Magic Hat (`+60`). The three `add [reg],-1` instructions become NOPs. |
| Powerups | Always-on powerup | Toggle + choice | F5 | `ActivatePowerups` has a built-in permanent-power slot (`LogicMgr+1CC[player]`) that sets that power's counter to 1000 each turn. The slot read becomes `mov ecx,power` and 1000 becomes 2, so the power lapses one turn after switching off. Choices: Super Guide, Flippers, Pyramid, Spooky Ball, Zen Ball, Fireball. |
| Powerups | Green pegs give | Toggle + choice | F6 | `DoPowerup` (`0046EDF0`) uses the master's power `LogicMgr+1C4[player]` when a green peg passes type 0. That read becomes `mov ecx,power`. All eleven Deluxe powers are offered. |
| Powerups | Lucky Spin always lands on | Toggle + choice | F7 | `DoSlotMachineResult` (`0045E830`) switches on its argument (0 Random Powerup, 1 Magic Hat, 2 Score Tripler, 3 Extra Ball) and stores it for `FinishSlotMachine`. The entry loads the chosen result into both `eax` and the stack argument. |
| Powerups | Add Zen Ball / Fireball charges | Action | F8 / F9 | Adds to `LogicMgr+20C[player]` / `+234[player]`. The shot consumer uses a charge whenever the count is positive. |
| Powerups | Add Super Guide / Flippers / Pyramid turns | Action | | Adds to `+1DC` / `+1E4` / `+1F4` (per player). `ActivatePowerups` shows them from the next turn. |
| Powerups | Always Triple Score / Always Magic Hat | Toggle (freeze) | | Holds `+58[player]` / `+60[player]` at 2 so `ActivatePowerups` sets the display flags `+68` / `+69` every turn. |
| Score & fever | Score multiplier | Toggle + choice | F10 | `CalcScoreMult` (`004370B0`) maps orange pegs left to x1 to x10. For any positive count it now skips the comparison chain and returns the chosen value (x10 to x500). With x100 or more, `PegHit` applies Peggle's own 100-point cap to large base values. |
| Score & fever | Add score | Action | F11 | Adds to `LogicMgr+174[player]`, the total that `IncScore` (`00448300`) maintains. |
| Level & progress | Next peg hit wins the level | Toggle | F12 | `BeatLevel` (`0043D580`) returns true. `PegHit` then starts the Extreme Fever finish on the next hit; `UpdatePostPostShot` calls `DoLevelDone`, and `RecordStats` counts the level as won. Switch it off after the level ends. |
| Level & progress | Unlock all Quick Play levels | Toggle | | `PlayerInfo::IsLevelUnlocked` (`004036B0`) returns true. Saved progress fields (`PlayerInfo+28/+2C`) are not written. |

Watches: Balls (`+17C`), Score (`+174`), Orange left (`+360`, size of the remaining goal-peg set), Multiplier (`+114`), Zen charges, Fireball charges, Super Guide turns.

## Addressing

Code patches are exact instruction signatures (16 to 33 bytes, executable pages of `popcapgame1.exe`) with expected original bytes, so AOB Forge refuses to write if the game version or code differs. Values use the board getter `A1 ?? ?? ?? ?? 8B 80 B8 07 00 00 C3` (`00404C80`): pointer steps `[match+1]`, `[slot]`, `[App+7B8]` (Board), `[Board+154]` (LogicMgr), then the field. Per-player values add an index read from `LogicMgr+128` (0 or 1) with scale 4. Freeze and action writes re-follow this chain every time, so they survive level changes. The engine refuses the write outside levels, when Board or LogicMgr is null.

The `PowerupType` order comes from the game's own name table at `006496A8`: 0 None, 1 Guide, 2 Flippers, 3 Multiball, 4 Pyramid, 5 SpaceBlast, 6 SpookyBall, 7 ZenBall, 8 ShotExtender, 9 FlowerPower, 10 Nudge, 11 TimeBomb, 12 Fireball, 13 LuckySpin. Function names follow the [Thunderball decompilation](https://github.com/teampopwork/Thunderball), which targets this build. Every address above was independently decoded from `C:\Users\Oliver\Downloads\popcapgame1.passive-recovered-analysis.exe`.

## Rebuild and verify

```powershell
# Regenerate the profile from the analysis image; --live also requires the running game's .text to match.
python tools/peggle_aobforge/gen_profile.py --live --out tools/peggle_aobforge/peggle-trainer.json   # needs: pip install pefile
# Resolve every feature and watch through AOB Forge's own engine against the running game (read-only).
./tools/peggle_aobforge/validate.ps1
```

## Verification status (16 September 2026)

- The live game's `.text` was byte-identical to the analysis image: no leftover `0xCC` breakpoints.
- Every code signature matched exactly once in both the image and the running game, with the expected original bytes.
- `validate.ps1` compiled AOB Forge's own `loadProfile`, `resolveFeatureGroup` and `findLiveAnchor`/`locateLiveValue`/`readLiveValue` and resolved all 18 features and 7 watches against PID 6260. It encoded every choice value and wrote nothing. Live readings matched the level on screen: 10 balls, 25 orange pegs, x1, player 0, master power 7 (Zen).
- The exported trainer attached automatically and rendered its menu and live watches.
- **Not yet gameplay-tested:** no feature has been switched on in-game. The behavior column comes from disassembly of the called functions and their other callers; "Next peg hit wins the level" and "Lucky Spin always lands on" have the most game-state interaction and should be tried first on a level you don't mind replaying.
