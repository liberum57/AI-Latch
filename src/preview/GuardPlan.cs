using System;
using System.IO;

// Pure decisions only. No WFP handles or privileged commands in the desktop app.
static class GuardPlan {
    // Deliberately narrow. Even a whole leaf name can collide outside known roots.
    static readonly string[][] Candidates={
        new[]{"codex.exe","chatgpt.exe","codex-command-runner.exe","codex-code-mode-host.exe",
              "codex-computer-use.exe","codex-computer-use-swift.exe"},
        new[]{"claude.exe","claude-ssh-proxy.exe","claude-ssh-broker.exe"},
        new[]{"gemini.exe","geminiapplauncher.exe","geminiconnector.exe"},
        new[]{"antigravity.exe","antigravity-x64.exe","agy-desktop-helper.exe","agy-desktop-rtc.exe"}
    };
    public static bool Stable(int id,string path) {
        if(id<0 || id>=Candidates.Length || String.IsNullOrEmpty(path)) return false;
        var leaf=Path.GetFileName(path);
        return Array.Exists(Candidates[id],x=>String.Equals(x,leaf,StringComparison.OrdinalIgnoreCase));
    }
    public static bool UnsafeRoute(RouteInfo r) {
        return r==null || r.Adapter!="CONSISTENT" || r.Direct!=0 || r.Other!=0 ||
            (r.State!="OBSERVED_PROXY" && r.State!="IDLE");
    }
    public static bool RecordDirect(bool prior, RouteInfo r, bool explicitCheck) {
        if(r!=null && (r.Direct>0 || r.State=="DIRECT_MODE" || r.State=="DIRECT_GROUP" ||
                      r.State=="OBSERVED_DIRECT")) return true;
        return prior && (!explicitCheck || UnsafeRoute(r) || r.State!="OBSERVED_PROXY" || r.Via<1);
    }
}
