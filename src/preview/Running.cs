using System;
using System.Collections.Generic;
using System.Management;
using System.Text.RegularExpressions;

// Snapshot only. Never grant access based on names, service settings, or ancestry.
static class Running {
    static readonly Regex Versioned=new Regex(@"^codex-command-runner-[0-9][0-9a-z.-]*\.exe$",
        RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    const string Service="codex-windows-sandbox-service.exe";
    static bool Eq(string a,string b) {return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
    public static int Owner(string name,string path,HashSet<string>[] groups,out bool known) {
        known=false;
        if(!String.IsNullOrEmpty(path)) {
            for(int i=0;i<groups.Length;i++) if(groups[i].Contains(path)) {
                known=true;
                return i;
            }
        }
        if(String.IsNullOrEmpty(name) || name.IndexOfAny(new[]{'\\','/'})>=0) return -1;
        if(Eq(name,Service) || Versioned.IsMatch(name)) return 0;
        for(int i=0;i<groups.Length;i++) if(GuardPlan.Stable(i,name)) return i;
        return -1;
    }
    public static bool ConfiguredService(string config,HashSet<string> paths) {
        if(String.IsNullOrWhiteSpace(config)) return false;
        string path=config.Trim();
        if(path[0]=='"') {
            int end=path.IndexOf('"',1);
            if(end<2 || (end+1<path.Length && !Char.IsWhiteSpace(path[end+1]))) return false;
            path=path.Substring(1,end-1);
        } else if(path.IndexOf(' ')>=0) return false;
        return path.EndsWith("\\"+Service,StringComparison.OrdinalIgnoreCase) && paths.Contains(path);
    }
    static bool ServiceHint(uint pid,HashSet<string> paths) {
        try {
            using(var query=new ManagementObjectSearcher(
                "SELECT PathName FROM Win32_Service WHERE Name='CodexSandboxService.OpenAI.Codex' AND State='Running' AND ProcessId="+pid)) {
                query.Options.Timeout=TimeSpan.FromSeconds(3);
                using(var results=query.Get()) foreach(ManagementBaseObject item in results)
                    using(item) if(ConfiguredService(item["PathName"] as string,paths)) return true;
            }
        } catch(Exception) {}
        return false;
    }
    public static void Read(HashSet<string>[] groups,AppRow[] apps) {
        try {
            using(var query=new ManagementObjectSearcher("SELECT Name,ExecutablePath,ProcessId FROM Win32_Process")) {
                query.Options.Timeout=TimeSpan.FromSeconds(5);
                using(var results=query.Get()) foreach(ManagementBaseObject item in results) using(item) {
                    string name=item["Name"] as string, path=item["ExecutablePath"] as string;
                    bool known;
                    int id=Owner(name,path,groups,out known);
                    if(id<0) continue;
                    if(known) apps[id].Running++;
                    else if(Eq(name,Service) && String.IsNullOrEmpty(path) &&
                        ServiceHint((uint)item["ProcessId"],groups[id])) apps[id].ServiceHints++;
                    else apps[id].Unresolved++;
                }
            }
        } catch(Exception) {
            foreach(var app in apps) app.ScanFailed=true;
        }
    }
}
