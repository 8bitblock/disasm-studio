"""Generates peggle-trainer.json, the AOB Forge 1.4 (profile version 4) trainer for the
English Steam Peggle Deluxe 1.01 popcapgame1.exe.

Each code patch names an instruction address in the clean analysis image, its exact
original bytes and its replacement. A signature is grown around every site until it is
unique in the whole image. With --live, the running game's .text must be byte-identical
at every signature (one match at the same address). Nothing is written to the game.

    python gen_profile.py --image C:/path/popcapgame1.analysis.exe [--live] [--out peggle-trainer.json]

Requires: pip install pefile
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import json
import re
import subprocess

import pefile

MODULE = "popcapgame1.exe"
parser = argparse.ArgumentParser()
parser.add_argument("--image", default=r"C:\Users\Oliver\Downloads\popcapgame1.passive-recovered-analysis.exe")
parser.add_argument("--live", action="store_true", help="also verify against the running popcapgame1.exe (read-only)")
parser.add_argument("--out")
args = parser.parse_args()

pe = pefile.PE(args.image, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
image = bytes(pe.get_memory_mapped_image())
text = next(s for s in pe.sections if s.Name.startswith(b".text"))
T0 = BASE + text.VirtualAddress
T1 = T0 + text.Misc_VirtualSize


def rd(va, n):
    return image[va - BASE:va - BASE + n]


def hexs(data):
    return " ".join(f"{x:02X}" for x in data)


def count_in(data, needle):
    return len(re.findall(re.escape(needle), data))


live_text = None
if args.live:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wt.HANDLE
    k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    listing = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {MODULE}", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    pids = [int(line.split('","')[1]) for line in listing.strip().splitlines() if line.startswith('"')]
    if len(pids) != 1:
        raise SystemExit(f"Expected exactly one running {MODULE}, found {len(pids)}")
    handle = k32.OpenProcess(0x0410, False, pids[0])  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    buffer = ctypes.create_string_buffer(T1 - T0)
    got = ctypes.c_size_t()
    if not handle or not k32.ReadProcessMemory(handle, ctypes.c_void_p(T0), buffer, T1 - T0, ctypes.byref(got)) or got.value != T1 - T0:
        raise SystemExit("Could not read the running game's .text section")
    live_text = buffer.raw
    differences = sum(1 for i in range(len(live_text)) if live_text[i] != image[T0 - BASE + i])
    print(f"Live PID {pids[0]}: .text differs from the image at {differences} byte(s)")


def unique_signature(site, length, minimum=16, before=8):
    start, end = site - before, site + length
    while end - start < minimum:
        end += 1
    for _ in range(200):
        blob = rd(start, end - start)
        if count_in(image, blob) == 1:
            return start, blob
        end += 2
        if end - start > 64:
            start -= 2
    raise SystemExit(f"No unique signature for {site:#x}")


def code_patch(site, original, replacement, before=8):
    original = bytes.fromhex(original.replace(" ", ""))
    if rd(site, len(original)) != original:
        raise SystemExit(f"Original bytes differ at {site:#x}: {hexs(rd(site, len(original)))}")
    start, blob = unique_signature(site, len(original), before=before)
    if live_text is not None:
        hits = [T0 + m.start() for m in re.finditer(re.escape(blob), live_text)]
        if hits != [start]:
            raise SystemExit(f"Live signature for {site:#x} matched {[hex(h) for h in hits]}, expected {start:#x}")
    return {"pattern": hexs(blob), "module": MODULE, "offset": site - start, "replacement": replacement,
            "expectedOriginal": hexs(original), "executableOnly": True, "includePrivate": False, "includeMapped": False}


# Board getter at 0x404C80: mov eax,[AppGlobal]; mov eax,[eax+7B8]; ret. Its operand at +1 is the App slot.
BOARD_GETTER = re.compile(rb"\xA1....\x8B\x80\xB8\x07\x00\x00\xC3", re.S)
if len(BOARD_GETTER.findall(image)) != 1 or (live_text is not None and len(BOARD_GETTER.findall(live_text)) != 1):
    raise SystemExit("The board getter signature is not unique")


def logic_value(field, per_player=True):
    value = {"pattern": "A1 ?? ?? ?? ?? 8B 80 B8 07 00 00 C3", "module": MODULE, "offset": 1, "executableOnly": True,
             "includePrivate": False, "includeMapped": False, "pointerWidth": 4, "allowOutsideModule": True,
             # [match+1] -> App slot, [slot] -> App, [App+7B8] -> Board, [Board+154] -> LogicMgr, + field.
             "pointerOffsets": [0, 0x7B8, 0x154, field], "valueType": "int32"}
    if per_player:  # LogicMgr+128 is the current player index (0 or 1); per-player arrays are int32[2].
        value.update({"indexOffset": 0x128, "indexScale": 4, "indexMax": 1})
    return value


def choices(pairs):
    return [{"label": label, "value": str(value)} for label, value in pairs]


features = []


def feature(name, category, description, patches, hotkey=0, kind="toggle", parameters=None):
    entry = {"name": name, "category": category, "description": description, "kind": kind, "hotkey": hotkey, "patches": patches}
    if parameters:
        entry["parameters"] = parameters
    features.append(entry)


def add_action(name, category, description, field, label, default, minimum, maximum, hotkey=0):
    patch = logic_value(field)
    patch.update({"operation": "add", "valueText": "{amount}"})
    feature(name, category, description, [patch], hotkey, "action",
            [{"id": "amount", "label": label, "type": "integer", "default": str(default), "min": str(minimum), "max": str(maximum)}])


def freeze_toggle(name, category, description, field, value):
    patch = logic_value(field)
    patch.update({"operation": "freeze", "valueText": str(value), "freezeIntervalMs": 100})
    feature(name, category, description, [patch])


# PowerupType: 1 Guide, 2 Flippers, 3 Multiball, 4 Pyramid, 5 SpaceBlast, 6 SpookyBall, 7 ZenBall,
# 8 ShotExtender, 9 FlowerPower, 12 Fireball, 13 LuckySpin. Turn counters: LogicMgr+1D4+8*type+4*player.
POWERS_ALWAYS = [("Super Guide", 1), ("Flippers", 2), ("Pyramid (bonus bucket)", 4), ("Spooky Ball", 6), ("Zen Ball", 7), ("Fireball", 12)]
POWERS_GREEN = [("Super Guide", 1), ("Flippers", 2), ("Multiball", 3), ("Pyramid (bonus bucket)", 4), ("Space Blast", 5),
                ("Spooky Ball", 6), ("Zen Ball", 7), ("Shot Extender", 8), ("Flower Power", 9), ("Fireball", 12), ("Lucky Spin", 13)]

# Balls & shots
feature("Infinite balls", "Balls & shots",
        "Firing no longer uses a ball. Skips the IncNumBalls(-1) call at the start of each shot; balls you win are still added.",
        [code_patch(0x46AD8C, "E8 EF 2A FF FF", "83 C4 0C 66 90")], hotkey=1)
feature("Free ball every shot", "Balls & shots",
        "The 25,000-point free ball threshold becomes 1 point, so your first scoring hit of every shot awards a free ball.",
        [code_patch(0x46E770, "A8 61 00 00", "01 00 00 00", before=3)], hotkey=2)
add_action("Add balls", "Balls & shots", "Adds balls to the current player right now.", 0x17C, "Balls", 5, 1, 99, hotkey=3)

# Powerups
feature("Powerups never run out", "Powerups",
        "Master powers (Super Guide, Flippers, Pyramid, Zen Ball, Fireball, Spooky Ball...) and Lucky Spin's Triple Score and Magic Hat keep all their remaining turns.",
        [code_patch(0x4615A1, "83 01 FF", "0F 1F 00"), code_patch(0x4615DE, "83 00 FF", "0F 1F 00"), code_patch(0x4615F6, "83 00 FF", "0F 1F 00")],
        hotkey=4)
feature("Always-on powerup", "Powerups",
        "The chosen power is active on every turn, starting next turn. Uses the game's built-in permanent-powerup slot; switching off lets it expire after the current turn.",
        [code_patch(0x461569, "8B 8C 86 CC 01 00 00 85 C9 74 0E 8D 04 48 C7 84 86 D4 01 00 00 E8 03 00 00",
                    "B9 {power:u32} 66 90 85 C9 74 0E 8D 04 48 C7 84 86 D4 01 00 00 02 00 00 00")],
        hotkey=5, parameters=[{"id": "power", "label": "Power", "type": "choice", "default": "7", "choices": choices(POWERS_ALWAYS)}])
feature("Green pegs give", "Powerups",
        "Green pegs award the chosen power instead of your master's. Lucky Spin's Random Powerup is unaffected.",
        [code_patch(0x46EE48, "8B 8C 87 C4 01 00 00", "B9 {power:u32} 66 90")],
        hotkey=6, parameters=[{"id": "power", "label": "Power", "type": "choice", "default": "12", "choices": choices(POWERS_GREEN)}])
feature("Lucky Spin always lands on", "Powerups",
        "Every Lucky Spin result becomes the chosen prize. The wheel animation is unchanged, so the pointer may stop elsewhere.",
        [code_patch(0x45E833, "8B 45 08 83 F8 03 56 8B F1 0F 87 BD 00 00 00", "B8 {result:u32} 89 45 08 56 8B F1 0F 1F 40 00")],
        hotkey=7, parameters=[{"id": "result", "label": "Prize", "type": "choice", "default": "3",
                              "choices": choices([("Extra Ball", 3), ("Score Tripler", 2), ("Magic Hat", 1), ("Random Powerup", 0)])}])
add_action("Add Zen Ball charges", "Powerups", "Adds Zen Ball charges now. A charge makes your next shot a Zen shot; one charge is used per turn.", 0x20C, "Charges", 1, 1, 20, hotkey=8)
add_action("Add Fireball charges", "Powerups", "Adds Fireball charges now. The ball burns through pegs while a charge remains; one charge is used per turn.", 0x234, "Charges", 1, 1, 20, hotkey=9)
add_action("Add Super Guide turns", "Powerups", "Adds Super Guide turns; the long aim guide appears from the next turn.", 0x1DC, "Turns", 3, 1, 50)
add_action("Add Flippers turns", "Powerups", "Adds Flippers turns; the flippers appear from the next turn.", 0x1E4, "Turns", 3, 1, 50)
add_action("Add Pyramid turns", "Powerups", "Adds Pyramid (bonus bucket) turns; it appears from the next turn.", 0x1F4, "Turns", 3, 1, 50)
freeze_toggle("Always Triple Score", "Powerups", "Keeps Lucky Spin's Triple Score active on every turn, starting next turn.", 0x58, 2)
freeze_toggle("Always Magic Hat", "Powerups", "Keeps Lucky Spin's Magic Hat active on every turn, starting next turn.", 0x60, 2)

# Score & fever
feature("Score multiplier", "Score & fever",
        "Replaces the normal x1 to x10 orange-peg multiplier with the chosen value on every peg hit. Very large multipliers use Peggle's own 100-point base cap for big pegs.",
        [code_patch(0x4370CC, "83 F8 03 7F 09 B8 0A 00 00 00", "0F 1F 44 00 00 B8 {multiplier:u32}")],
        hotkey=10, parameters=[{"id": "multiplier", "label": "Multiplier", "type": "choice", "default": "10",
                               "choices": choices([("x10", 10), ("x25", 25), ("x50", 50), ("x100", 100), ("x500", 500)])}])
add_action("Add score", "Score & fever", "Adds points to the current player's score.", 0x174, "Points", 100000, 1, 100000000, hotkey=11)

# Level & progress
feature("Next peg hit wins the level", "Level & progress",
        "BeatLevel always reports that every orange peg is cleared, so the next peg you hit starts the Extreme Fever finish and the level counts as won. Switch it off after the level ends.",
        [code_patch(0x43D580, "80 B9 FB", "B0 01 C3", before=4)], hotkey=12)
feature("Unlock all Quick Play levels", "Level & progress",
        "Every stage and level is selectable in Quick Play while this is on. Your saved adventure progress is not changed.",
        [code_patch(0x4036B3, "8B 41 28 8B 55 08", "B0 01 5D C2 08 00", before=3)])


def watch(name, field, per_player=True):
    value = logic_value(field, per_player)
    value.update({"name": name, "category": "Status"})
    return value


watches = [watch("Balls", 0x17C), watch("Score", 0x174), watch("Orange left", 0x360, False), watch("Multiplier", 0x114, False),
           watch("Zen charges", 0x20C), watch("Fireball charges", 0x234), watch("Super Guide turns", 0x1DC)]

profile = {"version": 4, "name": "Peggle Deluxe", "target": MODULE, "features": features, "watches": watches}
output = json.dumps(profile, indent=2) + "\n"
if args.out:
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(output)
    print(f"Wrote {args.out}: {len(features)} features, {len(watches)} watches")
else:
    print(output)
