using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

// Privileged steps. Each runs in its own elevated process and exits. The service
// program does the real work, so it can also repair and remove without this window.
static class Setup {
    public static readonly string Folder=Path.Combine(ProgramFiles(),"AITunGuard");
    public static readonly string Service=Path.Combine(Folder,"AITunGuard.exe");
    public static readonly string Window=Path.Combine(Folder,"AI-TUN-Guard.exe");
    static readonly string Result=Path.Combine(Folder,"setup.txt");
    // The earlier PowerShell edition. Kept until the user retires it.
    static readonly string Legacy=Path.Combine(ProgramFiles(),"AI-TUN-Guard");
    static readonly string Saved=Path.Combine(Folder,"previous-edition");

    static string ProgramFiles() {
        return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles); // 64-bit process
    }
    // Its folder is closed to ordinary users, so only its existence is visible here.
    public static bool LegacyPresent { get { return Directory.Exists(Legacy); } }
    public static bool LegacySaved { get { return !LegacyPresent && File.Exists(Path.Combine(Saved,"AiTunGuard.ps1")); } }
    public static string LastResult() {
        try { return File.ReadAllText(Result).Trim(); } catch(Exception) { return ""; }
    }
    static bool Elevated() {
        using(var me=WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
    }
    // Returns the exit code, or -1 when the user declined the Windows prompt.
    public static int Elevate(string command) {
        try {
            using(var p=Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,command) {
                Verb="runas",UseShellExecute=true })) { p.WaitForExit(); return p.ExitCode; }
        } catch(System.ComponentModel.Win32Exception e) {
            if(e.NativeErrorCode==1223) return -1;
            throw;
        }
    }
    public static int Run(string command) {
        if(!Elevated()) return Elevate(command); // Windows Settings starts the removal without rights
        try {
            if(command=="--install") Install();
            else if(command=="--repair") Repair();
            else if(command=="--uninstall") { Call(Service,"uninstall"); return 0; }
            else if(command=="--retire-previous") Retire();
            else if(command=="--restore-previous") Restore();
            else return 2;
            Note("OK");
            return 0;
        } catch(Exception e) {
            Note(e.Message);
            return 1;
        }
    }
    static void Note(string text) {
        try { if(Directory.Exists(Folder)) File.WriteAllText(Result,text+Environment.NewLine); } catch(Exception) { }
    }
    static void Install() {
        // Below Program Files, so only administrators can place or change files here.
        var folder=Directory.CreateDirectory(Folder);
        if((folder.Attributes&FileAttributes.ReparsePoint)!=0) throw new IOException("Program folder is redirected");
        string source=Assembly.GetExecutingAssembly().Location,fresh=Path.Combine(Folder,"AITunGuard.setup.exe");
        using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("service")) {
            if(data==null) throw new IOException("This build does not contain the service");
            using(var file=File.Create(fresh)) data.CopyTo(file);
        }
        try {
            if(!String.Equals(source,Window,StringComparison.OrdinalIgnoreCase)) {
                // An open window keeps its file in use. Windows still allows renaming it.
                string old=Window+".old";
                if(File.Exists(old)) try { File.Delete(old); } catch(Exception) { old=Window+"."+DateTime.Now.Ticks+".old"; }
                if(File.Exists(Window)) File.Move(Window,old);
                try { File.Copy(source,Window); }
                catch(Exception) { if(File.Exists(old)) { File.Delete(Window); File.Move(old,Window); } throw; }
            }
            Call(fresh,"install");
        } finally { if(File.Exists(fresh)) File.Delete(fresh); }
        Register();
    }
    static void Repair() {
        if(!File.Exists(Service) || !File.Exists(Window)) { Install(); return; }
        Call(Service,"repair");
        Register();
    }
    // Start menu and Windows Settings. The service program removes both.
    static void Register() {
        var type=Type.GetTypeFromProgID("WScript.Shell");
        dynamic shell=Activator.CreateInstance(type);
        dynamic link=shell.CreateShortcut(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),"AI-TUN-Guard.lnk"));
        link.TargetPath=Window;
        link.Save();
        using(var key=Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AITunGuard")) {
            key.SetValue("DisplayName","AI-TUN-Guard");
            key.SetValue("DisplayIcon",Window);
            key.SetValue("DisplayVersion",Assembly.GetExecutingAssembly().GetName().Version.ToString(3));
            key.SetValue("Publisher","AI-TUN-Guard");
            key.SetValue("UninstallString","\""+Window+"\" --uninstall");
            key.SetValue("NoModify",1);
            key.SetValue("EstimatedSize",(int)((new FileInfo(Window).Length+new FileInfo(Service).Length)/1024));
        }
    }
    static string Call(string program,string arguments) {
        using(var p=Process.Start(new ProcessStartInfo(program,arguments) { UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8 })) {
            var error=p.StandardError.ReadToEndAsync();
            string output=p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if(p.ExitCode!=0) throw new IOException((error.Result+" "+output).Trim());
            return output;
        }
    }
    static void Script(string file,string action) {
        Call(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+file+"\" -Action "+action);
    }
    // Only after the new protection is confirmed active, and with a way back.
    static void Retire() {
        if(!LegacyPresent) return;
        if(State.Read().Kind!=Kind.Protected) throw new IOException("The new protection is not active yet");
        // Every program it still blocks must already be covered here.
        var programs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        dynamic firewall=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
        foreach(dynamic rule in firewall.Rules)
            if((string)rule.Grouping=="AI-TUN-Guard" && File.Exists((string)rule.ApplicationName))
                programs.Add((string)rule.ApplicationName);
        var rest=new List<string>(programs);
        for(int i=0;i<rest.Count;i+=40)
            Call(Service,"plan \""+String.Join("\" \"",rest.GetRange(i,Math.Min(40,rest.Count-i)))+"\"");
        Directory.CreateDirectory(Saved);
        foreach(var name in new[]{"AiTunGuard.ps1","config.json"})
            File.Copy(Path.Combine(Legacy,name),Path.Combine(Saved,name),true);
        Script(Path.Combine(Saved,"AiTunGuard.ps1"),"uninstall");
    }
    static void Restore() {
        if(LegacySaved) Script(Path.Combine(Saved,"AiTunGuard.ps1"),"enable");
    }
}
