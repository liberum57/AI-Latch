using System;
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
        Console.WriteLine("13 route scenarios and 4 coverage cases passed.");
        return 0;
    }
}
