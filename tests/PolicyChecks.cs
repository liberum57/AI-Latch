using System;
using System.Net;
using System.Collections.Generic;
using System.Web.Script.Serialization;

class PolicyChecks {
    static readonly HashSet<string> paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase){@"C:\sample\app.exe"};
    static object Entry(string path,params string[] chain) {
        return new Dictionary<string,object>{
            {"metadata",new Dictionary<string,object>{{"processPath",path}}},
            {"chains",chain}};
    }
    static void Expect(string expected,object[] connections,string mode="rule",bool tun=true,
        bool strict=true,string selected="A",bool directOption=false) {
        var result=Mihomo.Evaluate(mode,tun,strict,selected,directOption,connections,paths);
        if(result.State!=expected) throw new Exception(expected+" expected, got "+result.State);
    }
    public static int Main() {
        var proxy=Entry(@"c:\sample\APP.exe","A","PROXY");
        var direct=Entry(@"C:\sample\app.exe","DIRECT");
        var other=Entry(@"C:\other\app.exe","DIRECT");
        var empty=new object[0];
        var sample=(Dictionary<string,object>)Entry(@"C:\sample\app.exe","PROXY");
        var meta=(Dictionary<string,object>)sample["metadata"];
        meta["type"]="Tun";
        var set=new object[]{sample,proxy,other};
        var entry=Mihomo.Evaluate("rule",true,true,"A",false,set,paths);
        if(entry.TunSamples!=1 || entry.Via!=2) throw new Exception("Unknown ingress counted");
        meta["type"]="Mixed";
        if(Mihomo.Evaluate("rule",true,true,"A",false,set,paths).TunSamples!=0)
            throw new Exception("Mixed counted as TUN");
        Expect("UNKNOWN",null);
        Expect("IDLE",empty);
        Expect("IDLE",new[]{other});
        Expect("OBSERVED_PROXY",new[]{proxy,other});
        Expect("OBSERVED_DIRECT",new[]{direct,proxy});
        Expect("OPTION",new[]{proxy},directOption:true);
        Expect("DIRECT_GROUP",empty,selected:"DIRECT");
        Expect("NO_NODE",empty,selected:"REJECT");
        Expect("NO_TUN",empty,tun:false);
        Expect("DIRECT_MODE",null,mode:"direct");
        Expect("OTHER_MODE",empty,mode:"global");
        Expect("ROUTING",empty,strict:false);
        Expect("OTHER_CHAIN",new[]{Entry(@"C:\sample\app.exe","unknown")});
        var active=new HashSet<string>(StringComparer.OrdinalIgnoreCase){@"C:\old\app.exe"};
        if(Inventory.Report("test",paths,active,false).Result!="CHECK") throw new Exception("Stale path accepted");
        active.UnionWith(paths);
        if(Inventory.Report("test",paths,active,false).Result!="MATCH") throw new Exception("Missing match");
        if(Inventory.Report("test",paths,active,true).Result!="UNKNOWN") throw new Exception("Incomplete scan");
        if(Inventory.Report("test",new HashSet<string>(),active,false).Result!="NOT FOUND") throw new Exception("Absent app");
        var ip=IPAddress.Parse("198.18.0.1");
        var list=new List<KeyValuePair<string,IPAddress>> {new KeyValuePair<string,IPAddress>("test",ip)};
        if(Interfaces.Inspect("test",ip,list)!="CONSISTENT") throw new Exception("Adapter not found");
        if(Interfaces.Inspect("other",ip,list)!="CONFLICT") throw new Exception("Wrong adapter accepted");
        list.Add(new KeyValuePair<string,IPAddress>("other",IPAddress.Parse("fdfe:dcba:9876::2")));
        if(Interfaces.Inspect("test",ip,list)!="CONFLICT") throw new Exception("IPv6 alias missed");
        if(Interfaces.Candidate(IPAddress.Parse("172.19.0.4")) ||
            !Interfaces.Candidate(IPAddress.Parse("172.18.0.3"))) throw new Exception("Range boundary");
        if(Interfaces.Inspect("test",ip,new KeyValuePair<string,IPAddress>[0])!="MISSING")
            throw new Exception("Missing adapter accepted");
        var graph=new Dictionary<string,object>();
        graph["PROXY"]=new Dictionary<string,object>{{"type","Selector"},{"all",new object[]{"inner"}},{"now","inner"}};
        var inner=new Dictionary<string,object>{{"type","Fallback"},{"all",new object[]{"node","alias"}},{"now","node"}};
        graph["inner"]=inner;
        graph["node"]=new Dictionary<string,object>{{"type","Http"}};
        graph["alias"]=new Dictionary<string,object>{{"type","Direct"}};
        bool risk;
        if(Mihomo.Resolve(graph,out risk)!="node" || !risk) throw new Exception("Hidden direct option");
        inner["now"]="alias";
        if(Mihomo.Resolve(graph,out risk)!="DIRECT") throw new Exception("Aliased direct");
        inner["now"]="PROXY";
        if(Mihomo.Resolve(graph,out risk)!=null) throw new Exception("Inconsistent group");
        inner["all"]=new object[]{"PROXY"};
        if(Mihomo.Resolve(graph,out risk)!=null) throw new Exception("Policy cycle");
        inner["now"]="node"; inner["all"]=new object[]{"node"};
        if(Mihomo.Resolve(graph,out risk)!="node" || risk) throw new Exception("Nested proxy");
        graph.Remove("node");
        if(Mihomo.Resolve(graph,out risk)!=null) throw new Exception("Missing proxy");
        if(!GuardPlan.Stable(0,@"C:\next\CODEX.exe") || !GuardPlan.Stable(1,@"C:\v1\Claude.exe") ||
           GuardPlan.Stable(0,"othercodex.exe") || GuardPlan.Stable(0,"node.exe") ||
           GuardPlan.Stable(0,"python.exe") || GuardPlan.Stable(3,"installer.exe") ||
           GuardPlan.Stable(2,"claude.exe")) throw new Exception("Unsafe name classification");
        var ok=new RouteInfo{State="OBSERVED_PROXY",Via=1,Adapter="CONSISTENT"};
        var idle=new RouteInfo{State="IDLE",Adapter="CONSISTENT"};
        if(!GuardPlan.RecordDirect(false,new RouteInfo{State="DIRECT_GROUP"},true) ||
           !GuardPlan.RecordDirect(true,ok,false) || !GuardPlan.RecordDirect(true,idle,true) ||
           !GuardPlan.RecordDirect(true,null,true) || GuardPlan.RecordDirect(true,ok,true))
            throw new Exception("Direct incident retention failed");
        ok.Adapter="CONFLICT";
        if(!GuardPlan.RecordDirect(true,ok,true)) throw new Exception("Conflict cleared warning");
        var tun=new Dictionary<string,object>{{"enable",true},{"strict-route",true},{"auto-route",true}};
        var config=new Dictionary<string,object>{{"mode","rule"},{"tun",tun}};
        if(Mihomo.Risk(config)!=null) throw new Exception("Unexpected quick risk");
        tun["strict-route"]=false;
        if(Mihomo.Risk(config)!="ROUTING") throw new Exception("Strict routing");
        tun["enable"]=false;
        if(Mihomo.Risk(config)!="NO_TUN") throw new Exception("TUN off");
        config.Remove("tun");
        if(Mihomo.Risk(config)!="UNKNOWN") throw new Exception("Incomplete configuration");
        config["mode"]="direct";
        if(Mihomo.Risk(config)!="DIRECT_MODE") throw new Exception("Direct mode missed");
        var groups=new HashSet<string>[4];
        for(int i=0;i<4;i++) groups[i]=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        groups[0].Add(@"C:\AI Suite\Node.exe");
        groups[0].Add(@"C:\AI Suite\codex-windows-sandbox-service.exe");
        groups[1].Add(@"C:\Vendor\v2\Claude.exe");
        bool matched;
        if(Running.Owner("node.exe",@"c:\ai suite\node.exe",groups,out matched)!=0 || !matched ||
           Running.Owner("node.exe",@"C:\Other\node.exe",groups,out matched)!=-1 || matched ||
           Running.Owner("CLAUDE.exe",@"C:\Vendor\v2\Claude.exe",groups,out matched)!=1 || !matched ||
           Running.Owner("claude.exe",@"C:\Other\Claude.exe",groups,out matched)!=1 || matched ||
           Running.Owner("Gemini.exe",null,groups,out matched)!=2 || matched ||
           Running.Owner("Antigravity.exe",null,groups,out matched)!=3 || matched ||
           Running.Owner("codex-command-runner-1.0-alpha.2.exe",null,groups,out matched)!=0 || matched ||
           Running.Owner("notcodex.exe",null,groups,out matched)!=-1)
            throw new Exception("Runtime ownership mismatch");
        if(!Running.ConfiguredService("\"C:\\AI Suite\\codex-windows-sandbox-service.exe\" --test",groups[0]) ||
           Running.ConfiguredService("\"C:\\AI Suite\\codex-windows-sandbox-service.exe\"extra",groups[0]) ||
           Running.ConfiguredService(@"C:\AI Suite\codex-windows-sandbox-service.exe",groups[0]) ||
           Running.ConfiguredService(@"C:\Other\codex-windows-sandbox-service.exe",groups[0]))
            throw new Exception("Service configuration parsing");
        var owned=new HashSet<string>(groups[0],StringComparer.OrdinalIgnoreCase);
        owned.UnionWith(groups[1]);
        var used=new object[]{Entry(@"c:\ai suite\NODE.EXE","PROXY"),Entry(@"C:\Other\node.exe","DIRECT"),
            Entry(@"C:\Vendor\v2\Claude.exe","PROXY"),Entry(@"C:\Vendor\v2\Claude.exe","DIRECT")};
        var aggregate=Mihomo.Evaluate("rule",true,true,"A",false,used,owned,groups);
        if(aggregate.Connections[0]!=1 || aggregate.Connections[1]!=2 || aggregate.Connections[2]!=0 ||
           aggregate.Direct!=1 || aggregate.Via!=2) throw new Exception("Cross-client flow attribution");
        if(Mihomo.Evaluate("rule",true,true,"A",false,null,owned,groups).Connections!=null)
            throw new Exception("Missing observations were counted as zero");
        string[] resultRules=PathRules.ForPrivate(new[]{@"C:\AI's Suite\Node.exe",@"c:\ai's suite\node.EXE"});
        if(resultRules.Length!=1 || resultRules[0]!=@"  - 'PROCESS-PATH,C:\AI''s Suite\Node.exe,Private'")
            throw new Exception("Path rule quoting");
        foreach(string invalid in new[]{"relative.exe",@"C:\safe\..\bad.exe",@"C:\*,DIRECT.exe",
                @"C:\test,REJECT.exe","C:\\a\nb.exe",@"\\server\app.exe",@"C:\alt:app.exe"}) {
            try { PathRules.ForPrivate(new[]{@"C:\safe.exe",invalid}); throw new Exception("Unsafe path accepted"); }
            catch(System.IO.InvalidDataException) {}
        }
        var registered=new HashSet<string>(StringComparer.OrdinalIgnoreCase){"Sample_App"};
        var summary=new AppRow();
        foreach(var family in new[]{"sample_app","Sample_App_Copy","!changed","",null})
            Running.Attribute(summary,registered,family);
        if(summary.Running!=3 || summary.Unresolved!=2 || summary.FamilyMatched!=1 ||
           summary.IdentityUnavailable!=1 || summary.Unpackaged!=1)
            throw new Exception("Package identity attribution");
        Console.WriteLine("Runtime identity checks passed.");
        Console.WriteLine("5 quick checks, 6 policy graph, 13 route scenarios, 4 path and 5 adapter checks passed.");
        return 0;
    }
}
