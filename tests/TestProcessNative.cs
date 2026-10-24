// Internal test runner transport. Assign the suspended child to a kill-on-close
// job before it can create descendants or inherit output pipes into them.
using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public sealed class DsOwnedTestProcess : IDisposable
{
    IntPtr job, process;
    uint processId;
    bool cleanupAttempted, cleanupComplete;
    const int MaximumCleanupProcesses=16384;
    public StreamReader StandardOutput { get; private set; }
    public StreamReader StandardError { get; private set; }

    [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes {
        public int Length; public IntPtr Descriptor; public int Inherit;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct StartupInfo {
        public int Size; public string Reserved, Desktop, Title;
        public uint X,Y,XSize,YSize,XCount,YCount,Fill,Flags;
        public ushort Show,ReservedSize; public IntPtr ReservedBytes,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInformation {
        public IntPtr Process,Thread; public uint ProcessId,ThreadId;
    }
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
        public long ProcessTime,JobTime; public uint Flags;
        public UIntPtr MinimumWorkingSet,MaximumWorkingSet;
        public uint ActiveProcesses; public UIntPtr Affinity;
        public uint Priority,Scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters {
        public ulong ReadOperations,WriteOperations,OtherOperations,ReadBytes,WriteBytes,OtherBytes;
    }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {
        public BasicLimits Basic; public IoCounters Io;
        public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimits info,uint size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int kind,IntPtr info,uint size,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint id);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool belongs);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SecurityAttributes attributes,uint size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,ref SecurityAttributes security,uint mode,uint attributes,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfo startup,out ProcessInformation info);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);

    static void Checked(bool success) { if(!success) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static void Close(ref IntPtr handle) { if(handle!=IntPtr.Zero && handle!=new IntPtr(-1)) CloseHandle(handle); handle=IntPtr.Zero; }
    static StreamReader Reader(ref IntPtr handle) {
        var safe=new SafeFileHandle(handle,true); handle=IntPtr.Zero;
        return new StreamReader(new FileStream(safe,FileAccess.Read),Encoding.UTF8,true);
    }

    public static DsOwnedTestProcess Start(string executable,string arguments,string directory) {
        var owned=new DsOwnedTestProcess();
        IntPtr stdoutRead=IntPtr.Zero,stdoutWrite=IntPtr.Zero,stderrRead=IntPtr.Zero,stderrWrite=IntPtr.Zero,input=IntPtr.Zero;
        ProcessInformation info=new ProcessInformation();
        try {
            owned.job=CreateJobObject(IntPtr.Zero,null);
            if(owned.job==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            var limits=new ExtendedLimits(); limits.Basic.Flags=0x2000; // KILL_ON_JOB_CLOSE
            Checked(SetInformationJobObject(owned.job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))));
            var security=new SecurityAttributes {Length=Marshal.SizeOf(typeof(SecurityAttributes)),Inherit=1};
            Checked(CreatePipe(out stdoutRead,out stdoutWrite,ref security,0));
            Checked(CreatePipe(out stderrRead,out stderrWrite,ref security,0));
            Checked(SetHandleInformation(stdoutRead,1,0));
            Checked(SetHandleInformation(stderrRead,1,0));
            input=CreateFile("NUL",0x80000000,3,ref security,3,0,IntPtr.Zero);
            if(input==new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var startup=new StartupInfo {Size=Marshal.SizeOf(typeof(StartupInfo)),Flags=0x100,Input=input,Output=stdoutWrite,Error=stderrWrite};
            var command=new StringBuilder("\""+executable+"\" "+arguments);
            Checked(CreateProcess(executable,command,IntPtr.Zero,IntPtr.Zero,true,0x08000004,IntPtr.Zero,directory,ref startup,out info)); // NO_WINDOW | SUSPENDED
            owned.process=info.Process;
            owned.processId=info.ProcessId;
            Checked(AssignProcessToJobObject(owned.job,owned.process));
            owned.StandardOutput=Reader(ref stdoutRead);
            owned.StandardError=Reader(ref stderrRead);
            if(ResumeThread(info.Thread)==0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error());
            return owned;
        } catch {
            // Assignment can fail in a restricted outer job. Never resume an
            // unowned child, and never leave a suspended process behind.
            if(owned.process!=IntPtr.Zero) TerminateProcess(owned.process,1);
            owned.Dispose(); throw;
        } finally {
            Close(ref info.Thread); Close(ref stdoutRead); Close(ref stdoutWrite);
            Close(ref stderrRead); Close(ref stderrWrite); Close(ref input);
        }
    }
    public bool WaitForExit(int milliseconds) {
        uint result=WaitForSingleObject(process,(uint)milliseconds);
        if(result==0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error());
        return result==0;
    }
    public int ExitCode {
        get {uint code; Checked(GetExitCodeProcess(process,out code));return unchecked((int)code);}
    }
    uint[] JobProcessIds() {
        for(int capacity=64;capacity<=MaximumCleanupProcesses;capacity*=2) {
            int bytes=checked(8+capacity*IntPtr.Size);
            IntPtr buffer=Marshal.AllocHGlobal(bytes);
            try {
                uint returned;
                bool success=QueryInformationJobObject(job,3,buffer,(uint)bytes,out returned);
                int error=success ? 0 : Marshal.GetLastWin32Error();
                if(!success && error!=234) throw new Win32Exception(error,"Cannot enumerate the owned test job.");
                if(!success) continue; // ERROR_MORE_DATA; retry with bounded storage
                uint assigned=unchecked((uint)Marshal.ReadInt32(buffer,0));
                uint count=unchecked((uint)Marshal.ReadInt32(buffer,4));
                if(count>capacity) throw new InvalidOperationException("Invalid owned-job process list.");
                if(assigned>count) continue;
                var ids=new uint[count];
                for(int i=0;i<ids.Length;i++) ids[i]=checked((uint)Marshal.ReadIntPtr(buffer,8+i*IntPtr.Size).ToInt64());
                return ids;
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidOperationException("Owned test job exceeds the 16384-process cleanup verification limit.");
    }
    static void WaitForTermination(IntPtr handle,Stopwatch timer,int milliseconds) {
        int remaining=(int)Math.Max(0,(long)milliseconds-timer.ElapsedMilliseconds);
        uint result=WaitForSingleObject(handle,(uint)remaining);
        if(result==0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error(),"Cannot verify owned test process termination.");
        if(result!=0) throw new TimeoutException("Owned test process cleanup did not complete within its deadline.");
    }
    public void TerminateAndWait(int milliseconds) {
        if(milliseconds<0) throw new ArgumentOutOfRangeException("milliseconds");
        if(cleanupComplete || job==IntPtr.Zero) return;
        if(cleanupAttempted) throw new InvalidOperationException("Owned test process cleanup previously failed.");
        cleanupAttempted=true;
        var timer=Stopwatch.StartNew();
        var held=new Dictionary<uint,IntPtr>();
        try {
            bool terminated=false;
            for(;;) {
                if(timer.ElapsedMilliseconds>milliseconds) throw new TimeoutException("Owned test job cleanup verification exceeded its deadline.");
                bool added=false, racedExit=false;
                foreach(uint id in JobProcessIds()) {
                    if(timer.ElapsedMilliseconds>milliseconds) throw new TimeoutException("Owned test job cleanup verification exceeded its deadline.");
                    if(id==processId || held.ContainsKey(id)) continue;
                    // A PID is only a lookup hint. Pin its object and verify exact
                    // job membership before waiting; never terminate by PID.
                    IntPtr child=OpenProcess(0x00101000,false,id); // SYNCHRONIZE | QUERY_LIMITED_INFORMATION
                    if(child==IntPtr.Zero) {
                        int error=Marshal.GetLastWin32Error();
                        if(error==87) {racedExit=true;continue;} // object disappeared after enumeration
                        throw new Win32Exception(error,"Cannot acquire an owned test process cleanup witness.");
                    }
                    try {
                        bool belongs; Checked(IsProcessInJob(child,job,out belongs));
                        if(!belongs) {racedExit=true;continue;} // PID recycled outside this job; never act on it
                        if(held.Count>=MaximumCleanupProcesses) throw new InvalidOperationException("Owned test cleanup witness limit exceeded.");
                        held.Add(id,child); child=IntPtr.Zero; added=true;
                    } finally { Close(ref child); }
                }
                if(terminated && !added && !racedExit) { cleanupComplete=true; return; }
                // Include descendants created while an earlier process was being
                // terminated, then enumerate once more after all pinned objects
                // are signaled. Held references prevent PID reuse across passes.
                // Capture exact witnesses before termination: a terminated job
                // can stop enumerating a child before its handle is signaled.
                Checked(TerminateJobObject(job,1));
                terminated=true;
                if(process!=IntPtr.Zero) WaitForTermination(process,timer,milliseconds);
                foreach(IntPtr child in held.Values) WaitForTermination(child,timer,milliseconds);
            }
        } finally {
            foreach(IntPtr child in held.Values) CloseHandle(child);
        }
        // Do not wait for accounting ActiveProcesses==0: exited process objects
        // can remain accounted while this runner or a fixture holds a reference.
    }
    public void Dispose() {
        try { if(!cleanupAttempted) TerminateAndWait(10000); }
        finally {
            Close(ref job); // kill-on-close remains the fallback after cleanup refusal
            Close(ref process);
            try { if(StandardOutput!=null) StandardOutput.Dispose(); }
            finally { if(StandardError!=null) StandardError.Dispose(); }
        }
    }
}
