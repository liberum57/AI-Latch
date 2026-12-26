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
        Console.WriteLine("13 route scenarios, 4 path and 5 adapter checks passed.");
        return 0;
    }
}
