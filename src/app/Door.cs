using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

// The main program of a desktop application, not its helpers and not a command line version.
struct Desk {
    public int App,Id;
    public DateTime Start; // UTC
    public long Raw;       // the same as Windows gives it, to recognise this very process again
}
sealed class Desktops {
    readonly Dictionary<int,Desk> cache=new Dictionary<int,Desk>();
    static readonly string[] names={"ChatGPT.exe","Claude.exe","Gemini.exe","Antigravity.exe"};
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern int GetCurrentProcessId();
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window,out int process);

    // Only a PID is needed, never the title or content of the active window.
    public static int Foreground(List<Desk> now) {
        int id;
        if(GetWindowThreadProcessId(GetForegroundWindow(),out id)!=0)
            foreach(var d in now) if(d.Id==id) return d.App;
        return -1;
    }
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
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int kind,IntPtr data,int size,out int needed);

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
    public List<Desk> Find() {
        var ids=Named(name=>Array.FindIndex(names,x=>String.Equals(name,x,StringComparison.OrdinalIgnoreCase)));
        if(ids==null) return null;
        int mine,session;
        if(!ProcessIdToSessionId(GetCurrentProcessId(),out mine)) return null;
        var found=new List<Desk>();
        foreach(var one in ids) {
            int id=one.Key;
            if(!ProcessIdToSessionId(id,out session) || session!=mine) continue;
            var process=OpenProcess(0x1000,false,id); // limited information only
            if(process==IntPtr.Zero) continue;
            try {
                long made,x,y,z;
                if(!GetProcessTimes(process,out made,out x,out y,out z)) continue;
                // Paths need another query only for a new instance. Before closing, check
                // the creation time again on the handle that will actually be used.
                Desk prior;
                if(cache.TryGetValue(id,out prior) && prior.Raw==made) { found.Add(prior); continue; }
                var text=new StringBuilder(1024);
                int size=text.Capacity;
                if(!QueryFullProcessImageNameW(process,0,text,ref size)) continue;
                int app=Which(text.ToString());
                if(app<0) continue;
                found.Add(new Desk { App=app,Id=id,Raw=made,Start=DateTime.FromFileTimeUtc(made) });
            } finally { CloseHandle(process); }
        }
        cache.Clear();
        foreach(var d in found) cache[d.Id]=d;
        found.Sort((a,b)=>a.Raw.CompareTo(b.Raw)); // the first one started the others
        return found;
    }
    // Numbers and names only, a hundred times cheaper than the full list. Current Windows 11 has it, others return null.
    // which: an index for a program name, or -1. Null: the list could not be read.
    internal static List<KeyValuePair<int,int>> Named(Func<string,int> which) { return Brief(which) ?? Full(which); }
    static void Add(List<KeyValuePair<int,int>> ids,int id,string name,Func<string,int> which) {
        int index=which(name);
        if(index>=0) ids.Add(new KeyValuePair<int,int>(id,index));
    }
    static List<KeyValuePair<int,int>> Brief(Func<string,int> which) {
        int size=256*1024,needed;
        var data=Marshal.AllocHGlobal(size);
        try {
            if(NtQuerySystemInformation(252,data,size,out needed)!=0) return null;
            var ids=new List<KeyValuePair<int,int>>();
            for(int at=0;;) {
                // offset of the next one, number, parent, sequence, name: length in bytes and address
                if(at<0 || at+48>size) return null;
                int next=Marshal.ReadInt32(data,at),length=(ushort)Marshal.ReadInt16(data,at+32);
                var name=Marshal.ReadIntPtr(data,at+40);
                if(name!=IntPtr.Zero && length<=520) Add(ids,(int)Marshal.ReadInt64(data,at+8),Marshal.PtrToStringUni(name,length/2),which);
                if(next==0) return ids;
                at+=next;
            }
        } finally { Marshal.FreeHGlobal(data); }
    }
    static List<KeyValuePair<int,int>> Full(Func<string,int> which) {
        var list=CreateToolhelp32Snapshot(2,0);
        if(list==new IntPtr(-1)) return null;
        try {
            var ids=new List<KeyValuePair<int,int>>();
            var entry=new Entry32 { Size=Marshal.SizeOf(typeof(Entry32)) };
            if(!Process32FirstW(list,ref entry)) return null;
            do Add(ids,entry.Id,entry.File,which); while(Process32NextW(list,ref entry));
            return ids;
        } finally { CloseHandle(list); }
    }
    // Only the process that was looked at. Its number may belong to another one by now.
    public static bool Close(Desk desk) {
        var process=OpenProcess(0x100000|0x1000|1,false,desk.Id);
        if(process==IntPtr.Zero) return Marshal.GetLastWin32Error()!=5 && !Exists(desk.Id);
        try {
            long made,x,y,z;
            if(!GetProcessTimes(process,out made,out x,out y,out z)) return false;
            // A helper may already be on its way out with the first process. Windows refuses to end it then.
            if(made!=desk.Raw) return true;
            TerminateProcess(process,0);
            return WaitForSingleObject(process,250)==0;
        } finally { CloseHandle(process); }
    }
    static bool Exists(int id) {
        try { using(Process.GetProcessById(id)) return true; } catch(ArgumentException) { return false; }
    }
}

// The service blocks network access. The tray helper only handles new desktop launches.
// No executable or launch request is retained for when the connection returns.
sealed class Door {
    public sealed class Step { public int App; public bool Closing,Notify,Again; public List<Desk> All; }
    static readonly TimeSpan Same=TimeSpan.FromSeconds(3);
    readonly bool[] had=new bool[Programs.Count];
    readonly DateTime[] last=new DateTime[Programs.Count];
    readonly List<Desk>[] prior=new List<Desk>[Programs.Count];
    readonly DateTime? watchingSince;
    readonly DateTime calm; // applications started before this stay open
    bool first=true;

    public Door(DateTime? watchingSince=null,DateTime? signedIn=null) {
        this.watchingSince=watchingSince;
        calm=signedIn.HasValue?signedIn.Value.AddSeconds(90):DateTime.MinValue;
    }
    // Programs that start with Windows can be faster than Clash. They stay open right after sign-in,
    // without network access like any other. Null: Windows does not tell, then nothing is excepted.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wtsapi32.dll",ExactSpelling=true)] static extern bool WTSQuerySessionInformationW(IntPtr server,int session,int kind,out IntPtr data,out int size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr data);
    public static DateTime? SignedIn() {
        IntPtr data;
        int size;
        try {
            if(!WTSQuerySessionInformationW(IntPtr.Zero,-1,24,out data,out size)) return null; // 24: WTSINFO of this session
            try {
                long time=size>=208?Marshal.ReadInt64(data,200):0; // LogonTime
                return time>0?DateTime.FromFileTimeUtc(time):(DateTime?)null;
            } finally { WTSFreeMemory(data); }
        } catch(Exception) { return null; }
    }

    internal static bool Strict(object choice) { return choice==null || Equals(choice,1); }
    public static bool Enabled {
        get { return !Setup.Preview && Strict(Registry.GetValue(MainWindow.Choice,"Hold",null)); }
        set { Registry.SetValue(MainWindow.Choice,"Hold",value?1:0); }
    }
    // since: when the outage was certain. A step for each application that was opened, closing or not.
    public List<Step> Look(List<Desk> now,bool cut,DateTime since,DateTime time,bool on,Func<bool> confirm=null) {
        var steps=new List<Step>();
        for(int i=0;i<had.Length;i++) {
            var all=now.FindAll(d=>d.App==i);
            if(!cut) last[i]=default(DateTime);
            var before=prior[i];
            prior[i]=all;
            if(all.Count==0) { had[i]=false; continue; }
            // There may be no empty sample between exit and relaunch. A surviving
            // instance, including any of its helpers, still protects unfinished work.
            if(had[i] && before!=null && all.Exists(d=>before.Exists(p=>p.Id==d.Id && p.Start==d.Start))) continue;
            // On startup leave every pre-existing instance alone, including one
            // opened during an earlier part of this outage while the tray was off.
            bool during=cut && all[0].Start>since &&
                (watchingSince.HasValue?all[0].Start>watchingSince.Value:!first);
            if(during && confirm!=null) {
                cut=during=confirm();
                confirm=null; // one fresh report for this batch
            }
            bool closing=during && on && all[0].Start>calm;
            had[i]=!closing;
            if(first && !during) continue;
            // Helpers left behind by the first process belong to the same attempt.
            bool again=during && last[i]>=since && time>=last[i] && time-last[i]<Same;
            if(during && !again) last[i]=time;
            steps.Add(new Step { App=i,All=all,Closing=closing,Notify=during && !again,Again=again });
        }
        first=false;
        return steps;
    }
    // A failed close leaves this instance alone until it exits.
    public void LeftOpen(int app) { had[app]=true; }
}
