using System;
using System.Collections.Generic;
using System.IO;
using System.ServiceProcess;
using System.Web.Script.Serialization;
using Microsoft.Win32;

enum Kind { Missing, Stopped, Starting, Waiting, Protected, Fault, Paused, Manual }

// What the background service last reported, plus whether it is alive right now.
// A stale file never counts as protection.
class State {
    public Kind Kind;
    public string Version="",Problem="";
    public int Filters,Repairs;
    public int[] Apps=new int[4];
    public DateTime Changed;
    public bool Running;
    public int Startup;
    public bool Active { get { return Kind==Kind.Protected || Kind==Kind.Waiting; } }
    public bool Configurable { get { return Startup==2 || Startup==3; } }
    public bool Auto { get { return Startup==2; } }
    public bool SameAs(State other) {
        if(Kind!=other.Kind || Version!=other.Version || Running!=other.Running || Startup!=other.Startup ||
           Problem!=other.Problem || Filters!=other.Filters || Repairs!=other.Repairs ||
           Changed!=other.Changed || Apps.Length!=other.Apps.Length) return false;
        for(int i=0;i<Apps.Length;i++) if(Apps[i]!=other.Apps[i]) return false;
        return true;
    }

    public static int StartMode() {
        try { return (int)Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AITunGuard","Start",0); }
        catch { return 0; }
    }

    public static State Read() {
        ServiceControllerStatus status;
        try { using(var c=new ServiceController("AITunGuard")) status=c.Status; }
        catch(InvalidOperationException e) {
            var error=e.InnerException as System.ComponentModel.Win32Exception;
            if(error!=null && error.NativeErrorCode==1060) return new State();
            return new State { Kind=Kind.Fault,Problem="Service query" };
        }
        string json="";
        try {
            using(var file=new FileStream(Path.Combine(Setup.Folder,"status.json"),FileMode.Open,FileAccess.Read,
                                          FileShare.ReadWrite|FileShare.Delete))
            using(var reader=new StreamReader(file)) json=reader.ReadToEnd();
        } catch(IOException) {} catch(UnauthorizedAccessException) {}
        return Parse(status,StartMode(),json);
    }
    public static State Parse(ServiceControllerStatus status,int startup,string json) {
        var s=new State { Running=status==ServiceControllerStatus.Running,Startup=startup,Kind=Kind.Stopped };
        if(status!=ServiceControllerStatus.Stopped && !s.Running) { s.Kind=Kind.Starting; return s; }
        try {
            var d=(Dictionary<string,object>)new JavaScriptSerializer().DeserializeObject(json);
            s.Version=(string)d["version"];
            s.Problem=(string)d["problem"];
            s.Filters=(int)d["filters"];
            s.Repairs=(int)d["repairs"];
            s.Apps=Array.ConvertAll((object[])d["apps"],x=>(int)x);
            s.Changed=new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc).AddSeconds(Convert.ToDouble(d["changed"])).ToLocalTime();
            var state=(string)d["state"];
            if(!s.Running) {
                if(state=="paused" && s.Filters==0) s.Kind=Kind.Paused;
                else if(startup==3) s.Kind=Kind.Manual;
                return s;
            }
            if(state=="starting") { s.Kind=Kind.Starting; return s; }
            s.Kind=state=="protected"?Kind.Protected:state=="waiting"?Kind.Waiting:Kind.Fault;
            if(s.Active) {
                if(s.Apps.Length!=4 || !String.IsNullOrEmpty(s.Problem)) throw new InvalidDataException();
                long ranges=0;
                foreach(int n in s.Apps) { if(n<0) throw new InvalidDataException(); ranges+=n; }
                if(ranges==0 || s.Filters!=ranges*(state=="protected"?6:4)) throw new InvalidDataException();
            }
        } catch(Exception e) {
            // Missing or half-written report from a running service.
            if(s.Running) { s.Kind=Kind.Fault; s.Problem=e.GetType().Name; }
        }
        return s;
    }
}
