using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

// The main program of a desktop application, not its helpers and not a command line version.
struct Desk {
    public int App,Id;
    public DateTime Start; // UTC
    public long Raw;       // the same as Windows gives it, to recognise this very process again
    public string Entry;   // how to open it again: its Start menu identity, or its file
}
static class Desktops {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Entry32 {
        public int Size,Usage,Id; public IntPtr Heap; public int Module,Threads,Parent,Priority,Flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string File;
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern IntPtr CreateToolhelp32Snapshot(int flags,int id);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",ExactSpelling=true)] static extern bool Process32FirstW(IntPtr list,ref Entry32 entry);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",ExactSpelling=true)] static extern bool Process32NextW(IntPtr list,ref Entry32 entry);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(int id,out int session);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(int access,bool inherit,int id);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern int WaitForSingleObject(IntPtr handle,int time);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process,int code);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr process,out long made,out long ended,out long kernel,out long user);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr process,int form,StringBuilder path,ref int size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int GetApplicationUserModelId(IntPtr process,ref int size,StringBuilder name);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int kind,IntPtr data,int size,out int needed);
    static readonly Regex Identity=new Regex(@"^[A-Za-z0-9.\-]+_[a-z0-9]{13}![A-Za-z0-9._\-]+$",RegexOptions.CultureInvariant);

    // By name and place. The command line version of Claude has the same file name, runs the work
    // of the desktop version and must never be touched. In doubt it is none of these.
    public static int Which(string path) {
        string p=(path ?? "").ToLowerInvariant(),name=p.Substring(p.LastIndexOf('\\')+1);
        if(name=="chatgpt.exe") return p.Contains(@"\windowsapps\openai.")?0:-1;
        if(name=="claude.exe") return !p.Contains(@"\resources\") && !p.Contains(@"\claude-code\") &&
            (p.Contains(@"\windowsapps\claude_") || p.Contains(@"\anthropicclaude\"))?1:-1;
        if(name=="gemini.exe") return p.Contains(@"\google\gemini\")?2:-1;
        return name=="antigravity.exe" && p.Contains(@"\antigravity\")?3:-1;
    }
    // Of this Windows session. Null: the list could not be read.
    public static List<Desk> Find() {
        var ids=Brief() ?? Full();
        if(ids==null) return null;
        int mine,session;
        using(var me=Process.GetCurrentProcess()) mine=me.SessionId;
        var found=new List<Desk>();
        foreach(int id in ids) {
            if(!ProcessIdToSessionId(id,out session) || session!=mine) continue;
            var process=OpenProcess(0x1000,false,id); // limited information only
            if(process==IntPtr.Zero) continue;
            try {
                var text=new StringBuilder(1024);
                int size=text.Capacity;
                long made,x,y,z;
                if(!QueryFullProcessImageNameW(process,0,text,ref size) || !GetProcessTimes(process,out made,out x,out y,out z)) continue;
                string path=text.ToString();
                int app=Which(path);
                if(app<0) continue;
                text.Clear();
                size=text.Capacity;
                string identity=GetApplicationUserModelId(process,ref size,text)==0?text.ToString():"";
                found.Add(new Desk { App=app,Id=id,Raw=made,Start=DateTime.FromFileTimeUtc(made),Entry=Identity.IsMatch(identity)?identity:path });
            } finally { CloseHandle(process); }
        }
        found.Sort((a,b)=>a.Raw.CompareTo(b.Raw)); // the first one started the others
        return found;
    }
    // Numbers and names only, a hundred times cheaper than the full list. Current Windows 11 has it, others return null.
    internal static List<int> Brief() {
        int size=256*1024,needed;
        var data=Marshal.AllocHGlobal(size);
        try {
            if(NtQuerySystemInformation(252,data,size,out needed)!=0) return null;
            var ids=new List<int>();
            for(int at=0;;) {
                // offset of the next one, number, parent, sequence, name: length in bytes and address
                if(at<0 || at+48>size) return null;
                int next=Marshal.ReadInt32(data,at),length=(ushort)Marshal.ReadInt16(data,at+32);
                var name=Marshal.ReadIntPtr(data,at+40);
                if(name!=IntPtr.Zero && length<=520 && Named(Marshal.PtrToStringUni(name,length/2))) ids.Add((int)Marshal.ReadInt64(data,at+8));
                if(next==0) return ids;
                at+=next;
            }
        } finally { Marshal.FreeHGlobal(data); }
    }
    internal static List<int> Full() {
        var list=CreateToolhelp32Snapshot(2,0);
        if(list==new IntPtr(-1)) return null;
        try {
            var ids=new List<int>();
            var entry=new Entry32 { Size=Marshal.SizeOf(typeof(Entry32)) };
            if(!Process32FirstW(list,ref entry)) return null;
            do if(Named(entry.File)) ids.Add(entry.Id); while(Process32NextW(list,ref entry));
            return ids;
        } finally { CloseHandle(list); }
    }
    static bool Named(string file) {
        foreach(string name in new[]{"ChatGPT.exe","Claude.exe","Gemini.exe","Antigravity.exe"})
            if(String.Equals(file,name,StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
    // Only the process that was looked at. Its number may belong to another one by now.
    public static bool Close(Desk desk) {
        var process=OpenProcess(0x100000|0x1000|1,false,desk.Id);
        if(process==IntPtr.Zero) return Marshal.GetLastWin32Error()!=5 && !Exists(desk.Id);
        try {
            long made,x,y,z;
            if(!GetProcessTimes(process,out made,out x,out y,out z)) return false;
            // A helper may already be on its way out with the first process. Windows refuses to end it then.
            return made!=desk.Raw || TerminateProcess(process,0) || WaitForSingleObject(process,500)==0;
        } finally { CloseHandle(process); }
    }
    static bool Exists(int id) {
        try { using(Process.GetProcessById(id)) return true; } catch(ArgumentException) { return false; }
    }
    // As the user would from the Start menu, without rights of its own.
    public static bool Open(string entry) {
        try {
            var start=Identity.IsMatch(entry)?
                new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe"),@"shell:AppsFolder\"+entry) { UseShellExecute=false }:
                new ProcessStartInfo(entry) { UseShellExecute=true,WorkingDirectory=Path.GetDirectoryName(entry) };
            if(Which(entry)<0 && !Identity.IsMatch(entry)) return false;
            using(Process.Start(start)) return true;
        } catch(Exception) { return false; } // moved by an update meanwhile
    }
}

// While Clash is gone or direct, an AI application that is opened now is closed again before it is
// of any use, and opened once the connection is confirmed. What ran before the outage is never
// touched: it may hold unfinished work. This is comfort only. The service blocks in any case.
sealed class Door {
    public sealed class Step { public int App; public bool Closing,Again; public List<Desk> All; }
    public struct Entry { public int App; public string Name; public double Age; public bool Late; }
    static readonly TimeSpan Same=TimeSpan.FromSeconds(3),Soon=TimeSpan.FromMinutes(10);
    readonly object gate=new object();
    readonly bool[] had=new bool[Programs.Count],allowed=new bool[Programs.Count];
    readonly DateTime[] held=new DateTime[Programs.Count],last=new DateTime[Programs.Count];
    readonly string[] entry=new string[Programs.Count];
    bool first=true;

    public static bool Enabled {
        get { return !Setup.Preview && !Equals(Registry.GetValue(MainWindow.Choice,"Hold",1),0); }
        set { Registry.SetValue(MainWindow.Choice,"Hold",value?1:0); }
    }
    // since: when the outage was certain. A step for each application that was opened, closing or not.
    public List<Step> Look(List<Desk> now,bool cut,DateTime since,DateTime time,bool on) {
        var steps=new List<Step>();
        lock(gate) {
            for(int i=0;i<had.Length;i++) {
                var all=now.FindAll(d=>d.App==i);
                if(!cut) allowed[i]=false;
                if(all.Count==0) { had[i]=false; continue; }
                if(had[i]) continue;
                bool closing=cut && on && !first && !allowed[i] && all[0].Start>since;
                if(!closing) {
                    had[i]=true;
                    held[i]=default(DateTime); // opened in some other way
                    if(!first) steps.Add(new Step { App=i,All=all });
                    continue;
                }
                // Helpers that the first process left behind are the same attempt.
                bool again=time-last[i]<Same && time>=last[i];
                last[i]=time;
                if(!again) { held[i]=time; entry[i]=all[0].Entry; }
                steps.Add(new Step { App=i,All=all,Closing=true,Again=again });
            }
            first=false;
        }
        return steps;
    }
    // Its reminder comes from here, not from the ordinary one about an application without network.
    public bool Handles(int app) { lock(gate) return !had[app] && !allowed[app]; }
    public bool Waiting { get { lock(gate) return Array.Exists(held,t=>t!=default(DateTime)); } }
    // Opened all the same. Until the outage is over it is left alone.
    public string Allow(int app) { lock(gate) { allowed[app]=true; held[app]=default(DateTime); return entry[app]; } }
    public void Drop(int app) { lock(gate) held[app]=default(DateTime); }
    // The connection is confirmed. After a long time nobody expects a window: then it is only offered.
    public List<Entry> Release(DateTime time) {
        var list=new List<Entry>();
        lock(gate) for(int i=0;i<held.Length;i++) {
            if(held[i]==default(DateTime)) continue;
            var age=time-held[i];
            list.Add(new Entry { App=i,Name=entry[i],Age=age.TotalSeconds,Late=age<TimeSpan.Zero || age>Soon });
            held[i]=default(DateTime);
        }
        return list;
    }
}
