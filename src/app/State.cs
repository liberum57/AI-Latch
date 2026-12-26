using System;
using System.Collections.Generic;
using System.IO;
using System.ServiceProcess;
using System.Web.Script.Serialization;

enum Kind { Missing, Stopped, Waiting, Protected, Fault }

// What the background service last reported, plus whether it is alive right now.
// A stale file never counts as protection.
class State {
    public Kind Kind;
    public string Version="",Problem="";
    public int Filters,Repairs;
    public int[] Apps=new int[4];
    public DateTime Changed;

    public static State Read() {
        var s=new State();
        ServiceControllerStatus status;
        try { using(var c=new ServiceController("AITunGuard")) status=c.Status; }
        catch(InvalidOperationException) { return s; }
        s.Kind=Kind.Stopped;
        try {
            var d=(Dictionary<string,object>)new JavaScriptSerializer().DeserializeObject(
                File.ReadAllText(Path.Combine(Setup.Folder,"status.json")));
            s.Version=(string)d["version"];
            s.Problem=(string)d["problem"];
            s.Filters=(int)d["filters"];
            s.Repairs=(int)d["repairs"];
            s.Apps=Array.ConvertAll((object[])d["apps"],x=>(int)x);
            s.Changed=new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc).AddSeconds(Convert.ToDouble(d["changed"])).ToLocalTime();
            if(status!=ServiceControllerStatus.Running) return s;
            var state=(string)d["state"];
            s.Kind=state=="protected"?Kind.Protected:state=="waiting" || state=="starting"?Kind.Waiting:Kind.Fault;
        } catch(Exception e) {
            // Missing or half-written report from a running service.
            if(status==ServiceControllerStatus.Running) { s.Kind=Kind.Fault; s.Problem=e.GetType().Name; }
        }
        return s;
    }
}
