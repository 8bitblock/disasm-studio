# UPX ground-truth fixtures

Inputs for `upx_unpack_test`. Each file is a small program built in this repository and packed with
the official UPX 5.3.0 release (`upx-5.3.0-win64.zip`, SHA-256
`d127996c76615e431be810e9c8d2910dbe3dd400600c5c0c50276fc5a17a9705`). The test requires
`Core/UpxUnpack` to reproduce the exact bytes `upx -d` writes. It checks the size and FNV-1a 64
hash of each result and also checks the restored entry point, imports, exports and resources.

Sources (stored as `.txt` so the build inventory does not treat them as project sources):
`gt.c.txt`, `gt.rc.txt` (EXE with imports, base relocations, a function-pointer table, a
16 KiB data table and a version/RCDATA resource) and `gtdll.c.txt` (DLL with three exports).

Regenerate from a VS 2022 developer prompt for each of `x86` and `x64`:

```bat
rc /nologo /fo gt_%A%.res gt.rc
cl /nologo /O1 /MD /GS- gt.c gt_%A%.res /Fe:gt_%A%.exe user32.lib advapi32.lib /link /DYNAMICBASE /INCREMENTAL:NO
cl /nologo /O1 /MD /GS- /LD gtdll.c /Fe:gtdll_%A%.dll /link /DYNAMICBASE /INCREMENTAL:NO
upx -q --nrv2b -f -o gt_%A%.nrv2b.exe gt_%A%.exe     (also --nrv2d, --nrv2e, --lzma, --exact)
upx -q -d -f -o expected.exe gt_%A%.nrv2b.exe          (reference output for the hashes)
```

UPX refuses LZMA for the tiny DLLs (`NotCompressibleException`), so the EXEs cover LZMA.
`--exact` produces pack-header version 14; `upx -d` restores those byte-identically to the
unpacked originals. Rebuilding with a different compiler or UPX version changes the bytes, so
update the hashes in `tests/upx_unpack_test.cpp` whenever the fixtures change.

The packed files contain UPX's runtime stub. The UPX licence's special exception permits
distributing packed executables under any terms.
