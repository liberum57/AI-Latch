using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net.NetworkInformation;
using System.Threading;
using Microsoft.Win32;

// Watch only while the user has the preview open. A change is a request for
// another inventory, never evidence that a particular executable is trusted.
sealed class Observe : IDisposable {
    readonly List<FileSystemWatcher> dirs = new List<FileSystemWatcher>();
    EventLogWatcher store;
    bool system, network;
    long change;
    public long LastChange { get { return Interlocked.Read(ref change); } }
    void Signal(object sender, EventArgs e) {
        Interlocked.Exchange(ref change, Stopwatch.GetTimestamp());
    }
    void TryWatch(string root,string suffix) {
        var path=Path.Combine(root,suffix);
        if(!Directory.Exists(path)) return;
        FileSystemWatcher w=null;
        try {
            w=new FileSystemWatcher(path);
            w.NotifyFilter=NotifyFilters.FileName|NotifyFilters.DirectoryName;
            w.IncludeSubdirectories=true;
            w.Created+=Changed;
            w.Renamed+=Changed;
            w.Error+=Signal;
            w.EnableRaisingEvents=true;
            dirs.Add(w);
        } catch (Exception) { if(w!=null) w.Dispose(); }
    }
    void Changed(object sender, FileSystemEventArgs e) {
        if(e.FullPath.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
            Directory.Exists(e.FullPath)) Signal(sender,e);
    }
    public void Rebind() {
        foreach(var dir in dirs) dir.Dispose();
        dirs.Clear();
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach(var suffix in new [] { @"OpenAI\Codex", "AnthropicClaude", "Claude-Data",
            @"Google\Gemini", @"Programs\Antigravity", "antigravity-updater" }) TryWatch(local,suffix);
        TryWatch(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),@"Claude\claude-code");
        TryWatch(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),@".codex\plugins\cache\openai-bundled");
    }
    public Observe() {
        Rebind();
        try {
            var query=new EventLogQuery("Microsoft-Windows-AppXDeploymentServer/Operational",
                PathType.LogName,"*[System[(EventID=400)]]");
            store=new EventLogWatcher(query);
            store.EventRecordWritten+=delegate(object sender,EventRecordWrittenEventArgs e) {
                if(e.EventRecord!=null) { e.EventRecord.Dispose(); Signal(sender,e); }
            };
            store.Enabled=true;
        } catch(Exception) { if(store!=null) store.Dispose(); store=null; }
        try { NetworkChange.NetworkAddressChanged+=Signal; network=true; } catch(Exception) {}
        try { SystemEvents.PowerModeChanged+=Power; system=true; } catch(Exception) {}
    }
    void Power(object sender, PowerModeChangedEventArgs e) {
        if(e.Mode==PowerModes.Resume) Signal(sender,e);
    }
    public void Dispose() {
        if(network) NetworkChange.NetworkAddressChanged-=Signal;
        if(system) SystemEvents.PowerModeChanged-=Power;
        if(store!=null) store.Dispose();
        foreach(var dir in dirs) dir.Dispose();
        dirs.Clear();
    }
}
