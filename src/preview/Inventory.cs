using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;

static class Inventory {
    static readonly StringComparer IgnoreCase=StringComparer.OrdinalIgnoreCase;
    public static readonly string[] Names={"Codex / ChatGPT","Claude","Gemini","Antigravity"};
    static object Property(object target,string name) {
        return target.GetType().GetProperty(name).GetValue(target,null);
    }
    public static IEnumerable<string> Roots(int id) {
        var root=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local=Path.Combine(root,@"AppData\Local");
        if(id==0) {
            foreach(var path in new[]{@"AppData\Local\OpenAI\Codex\bin",@"AppData\Local\OpenAI\Codex\runtimes",
                @".codex\.sandbox-bin",@".codex\plugins\.plugin-appserver",@".codex\plugins\cache\openai-bundled",
                @".codex\.tmp\bundled-marketplaces\openai-bundled"}) yield return Path.Combine(root,path);
        } else if(id==1) {
            yield return Path.Combine(local,"AnthropicClaude");
            yield return Path.Combine(root,@"AppData\Roaming\Claude\claude-code");
            foreach(var folder in new[]{"Claude-Data","Packages"}) {
                string parent=Path.Combine(local,folder);
                if(!Directory.Exists(parent)) continue;
                foreach(var dir in Directory.EnumerateDirectories(parent,"Claude_*"))
                    yield return Path.Combine(dir,folder=="Packages"?@"LocalCache\Roaming":"claude-code");
            }
        } else if(id==2) yield return Path.Combine(local,@"Google\Gemini");
        else {
            yield return Path.Combine(local,@"Programs\Antigravity");
            yield return Path.Combine(local,"antigravity-updater");
        }
    }
    static void Collect(string root,HashSet<string> paths) {
        var pending=new Stack<string>();
        pending.Push(root);
        while(pending.Count>0) {
            string dir=pending.Pop();
            FileAttributes attrs;
            try { attrs=File.GetAttributes(dir); }
            catch (DirectoryNotFoundException) { if(dir==root) return; throw; }
            catch (FileNotFoundException) { if(dir==root) return; throw; }
            // Do not follow aliases such as the bundled plugin's "latest" junction.
            // Enumerate the actual version directories independently.
            if((attrs&FileAttributes.ReparsePoint)!=0) {
                if(dir==root) throw new IOException("Unsupported root");
                continue;
            }
            foreach(var item in Directory.EnumerateFiles(dir,"*.exe")) {
                if(!Path.GetExtension(item).Equals(".exe",StringComparison.OrdinalIgnoreCase) ||
                    Path.GetFileName(item).StartsWith("Uninstall",StringComparison.OrdinalIgnoreCase)) continue;
                if((File.GetAttributes(item)&FileAttributes.ReparsePoint)!=0) throw new IOException();
                paths.Add(item);
            }
            foreach(var child in Directory.EnumerateDirectories(dir)) pending.Push(child);
        }
    }
    static void ReadActive(string statement,Action<ManagementBaseObject> use) {
        using(var q=new ManagementObjectSearcher(@"root\StandardCimv2",statement)) {
            // An implicit store can include configured rules that are not enforced.
            q.Options.Context.Add("PolicyStore","ActiveStore");
            q.Options.Timeout=TimeSpan.FromSeconds(8);
            using(var records=q.Get()) foreach(ManagementBaseObject entry in records)
                using(entry) use(entry);
        }
    }
    static int Num(ManagementBaseObject entry,string key) {
        return (int)(ushort)entry[key];
    }
    public static HashSet<string> ActivePaths(out string status) {
        var active=new HashSet<string>(IgnoreCase);
        var mapped=new HashSet<string>(IgnoreCase);
        int count=0;
        bool enabled=true;
        ReadActive("SELECT * FROM MSFT_NetFirewallProfile",delegate(ManagementBaseObject row){
            count++;
            enabled &= Num(row,"Enabled")==1 && Num(row,"AllowLocalFirewallRules")!=0;
        });
        status=count!=3?"UNKNOWN":enabled?"ON":"CHECK";
        ReadActive("SELECT * FROM MSFT_NetFirewallRule WHERE RuleGroup = 'AI-TUN-Guard'",delegate(ManagementBaseObject row){
            // NetSecurity enums: enabled, outbound, block, all profiles, OK, enforced.
            if(Num(row,"Enabled")==1 && Num(row,"Direction")==2 && Num(row,"Action")==4 &&
               Num(row,"Profiles")==0 && Num(row,"PrimaryStatus")==1 &&
               Array.IndexOf((ushort[])row["EnforcementStatus"],(ushort)1)>=0)
                active.Add((string)row["InstanceID"]);
        });
        if(active.Count>0) ReadActive("SELECT * FROM MSFT_NetApplicationFilter",delegate(ManagementBaseObject row){
            string id=(string)row["InstanceID"];
            if(active.Contains(id)) {
                string path=(string)row["AppPath"];
                if(String.IsNullOrWhiteSpace(path)) throw new InvalidDataException();
                mapped.Add(path);
                active.Remove(id);
            }
        });
        if(active.Count>0) throw new InvalidDataException("Incomplete filter data");
        return mapped;
    }
    public static HashSet<string>[] Discover(bool[] incomplete) {
        return DiscoverWithFamilies(incomplete,null);
    }
    static HashSet<string>[] DiscoverWithFamilies(bool[] incomplete,HashSet<string>[] families) {
        var groups=Names.Select(x=>new HashSet<string>(IgnoreCase)).ToArray();
        for(int i=0;i<groups.Length;i++) {
            try { foreach(string dir in Roots(i)) Collect(dir,groups[i]); }
            catch(Exception) {incomplete[i]=true;}
        }
        try {
            Type type=Type.GetType("Windows.Management.Deployment.PackageManager, Windows.Management.Deployment, ContentType=WindowsRuntime",true);
            var packages=(IEnumerable)type.GetMethod("FindPackagesForUser",new[]{typeof(string)}).Invoke(
                Activator.CreateInstance(type),new object[]{""});
            foreach(object package in packages) {
                string name=(string)Property(Property(package,"Id"),"Name");
                int id=String.Equals(name,"Claude",StringComparison.OrdinalIgnoreCase)?1:
                    (String.Equals(name,"OpenAI.Codex",StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("OpenAI.CodexPrimaryRuntime.",StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("OpenAI.ChatGPT",StringComparison.OrdinalIgnoreCase))?0:-1;
                if(id<0) continue;
                try {
                    Collect((string)Property(Property(package,"InstalledLocation"),"Path"),groups[id]);
                    if(families!=null) families[id].Add((string)Property(Property(package,"Id"),"FamilyName"));
                }
                catch(Exception) {incomplete[id]=true;}
            }
        } catch(Exception) { incomplete[0]=incomplete[1]=true; }
        return groups;
    }
    public static AppRow Report(string name,HashSet<string> paths,HashSet<string> active,bool incomplete) {
        int found=paths.Count(active.Contains);
        return new AppRow {App=name, Paths=paths.Count, Matched=found,
            Result=incomplete?"UNKNOWN":paths.Count==0?"NOT FOUND":found==paths.Count?"MATCH":"CHECK"};
    }
    public static Snapshot Scan() {
        var warnings=new bool[Names.Length];
        var families=Names.Select(x=>new HashSet<string>(IgnoreCase)).ToArray();
        var groups=DiscoverWithFamilies(warnings,families);
        var result=new Snapshot();
        var paths=new HashSet<string>(IgnoreCase);
        var active=new HashSet<string>(IgnoreCase);
        try {active=ActivePaths(out result.Firewall);}
        catch(Exception) {result.Firewall="UNKNOWN";}
        result.Apps=new AppRow[Names.Length];
        for(int i=0;i<Names.Length;i++) {
            result.Apps[i]=Report(Names[i],groups[i],active,warnings[i]||result.Firewall=="UNKNOWN");
            result.Apps[i].StableCandidates=groups[i].Count(path=>GuardPlan.Stable(i,path));
            if(!warnings[i] && groups[i].Count>0) {
                try { result.Apps[i].PathPlanReady=PathRules.ForPrivate(groups[i]).Length==groups[i].Count; }
                catch(InvalidDataException) { result.Apps[i].PathPlanReady=false; }
            }
            paths.UnionWith(groups[i]);
        }
        Running.Read(groups,families,result.Apps);
        result.Known=paths;
        result.Groups=groups;
        result.Route=Mihomo.Read(paths,groups);
        return result;
    }
}
