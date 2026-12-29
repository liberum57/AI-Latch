using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

// Privileged steps. Each runs in its own elevated process and exits. The service
// program does the real work, so it can also repair and remove without this window.
static class Setup {
    // A development build has no service inside. It must never change the installed protection,
    // neither from its window nor from the command line.
    public static readonly bool Preview=Assembly.GetExecutingAssembly().GetManifestResourceInfo("service")==null;
    public static readonly string Folder=Path.Combine(ProgramFiles(),"AILatch");
    public static readonly string Service=Path.Combine(Folder,"AILatch.exe");
    public static readonly string Window=Path.Combine(Folder,"AI-Latch.exe");
    // The same product under the name used before. Its service program can still manage itself.
    public static readonly string FormerFolder=Path.Combine(ProgramFiles(),"AITunGuard");
    public static readonly string FormerWindow=Path.Combine(FormerFolder,"AI-TUN-Guard.exe");
    static string Present { get {
        string former=Path.Combine(FormerFolder,"AITunGuard.exe");
        return File.Exists(Service) || !File.Exists(former)?Service:former;
    } }
    static readonly string Result=Path.Combine(Folder,"setup.txt");
    // The earlier PowerShell edition. Kept until the user retires it.
    static readonly string Legacy=Path.Combine(ProgramFiles(),"AI-TUN-Guard");

    static string ProgramFiles() {
        return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles); // 64-bit process
    }
    // Its folder is closed to ordinary users, so only its existence is visible here.
    public static bool LegacyPresent { get { return Directory.Exists(Legacy); } }
    public static string LastResult() {
        try { return File.ReadAllText(Result).Trim(); } catch(Exception) { return ""; }
    }
    static bool Elevated() {
        using(var me=WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
    }
    // Returns the exit code, or -1 when the user declined the Windows prompt.
    public static int Elevate(string command,string program=null) {
        if(Preview) return 3;
        try {
            using(var p=Process.Start(new ProcessStartInfo(program ?? Assembly.GetExecutingAssembly().Location,command) {
                Verb="runas",UseShellExecute=true })) { p.WaitForExit(); return p.ExitCode; }
        } catch(System.ComponentModel.Win32Exception e) {
            if(e.NativeErrorCode==1223) return -1;
            throw;
        }
    }
    // Installs a downloaded package over the present version. The file stays locked from the
    // last comparison until its installer has finished, so nobody can exchange it in between.
    public static int Update(byte[] program,Release release) {
        if(Preview) return 3;
        string folder=Path.Combine(Path.GetTempPath(),"AI-Latch-"+Guid.NewGuid().ToString("N"));
        string file=Path.Combine(folder,"AI-Latch.exe");
        Directory.CreateDirectory(folder);
        try {
            File.WriteAllBytes(file,program);
            using(var held=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if(Updates.Hash(held)!=release.Hash ||
                   new Version(FileVersionInfo.GetVersionInfo(file).FileVersion).ToString(3)!=release.Version.ToString(3))
                    throw new IOException("The downloaded package does not match the release");
                return Elevate("--install",file);
            }
        } finally { try { Directory.Delete(folder,true); } catch(Exception) { } }
    }
    public static int Run(string command) {
        if(Preview) return 3;
        if(!Elevated()) { // Windows Settings starts the removal without rights
            int code=Elevate(command);
            if(code==0 && (command=="--install" || command=="--install-observe")) Background.Default(); // for the user, not the administrator
            // The tray leaves at once, before it can mistake the missing service for a fault.
            if(code==0 && command=="--uninstall") try { Background.Set(false); } catch(Exception) { }
            return code;
        }
        // The service serializes its own changes. Also cover the earlier extraction and
        // window swap, including launches from two different package directories.
        bool first;
        using(new System.Threading.Mutex(false,@"Global\AILatch-Setup",out first)) {
            if(!first) return 4;
            return Manage(command);
        }
    }
    static int Manage(string command) {
        try {
            if(command=="--install") Install();
            else if(command=="--install-observe") { Install(); Call(Present,"record-on"); }
            else if(command=="--repair") Repair();
            else if(command=="--recheck" || command=="--record-on" || command=="--record-off" ||
                    command=="--pause" || command=="--resume" || command=="--auto-on" || command=="--auto-off")
                Call(Present,command.Substring(2));
            else if(command=="--uninstall") {
                Call(Present,"uninstall");
                try { File.Delete(Shortcut(MainWindow.Product)); } catch(Exception) { } // a service from before the new name leaves it
                return 0;
            }
            else if(command=="--retire-previous") Retire();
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
        string source=Assembly.GetExecutingAssembly().Location,fresh=Path.Combine(Folder,"AILatch.setup.exe");
        using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("service")) {
            if(data==null) throw new IOException("This build does not contain the service");
            using(var file=File.Create(fresh)) data.CopyTo(file);
        }
        // Window and service change together. The service program returns to its previous
        // version when the new one fails, so the window has to do the same.
        bool swap=!String.Equals(source,Window,StringComparison.OrdinalIgnoreCase),moved=false;
        string old=null;
        var before=Former();
        try {
            if(swap) {
                old=Aside();
                moved=true;
                File.Copy(source,Window);
            }
            Call(fresh,"install");
        } catch(Exception problem) {
            // If the first rename failed, the original window is still in place.
            if(moved) try {
                string failed=Aside();
                if(old!=null) File.Move(old,Window);
                if(failed!=null) try { File.Delete(failed); } catch(IOException) { }
            } catch(Exception restore) {
                throw new IOException("Window rollback failed. "+restore.Message+" "+problem.Message,restore);
            }
            throw;
        } finally { try { File.Delete(fresh); } catch(Exception) { } }
        Register();
        // Its program is gone, and it would offer to install the earlier version again.
        foreach(var window in before) using(window) try { window.CloseMainWindow(); } catch(Exception) { }
        // Only clean backups after both programs have been installed successfully.
        try {
            foreach(string left in Directory.GetFiles(Folder,"AI-Latch.exe*.old"))
                try { File.Delete(left); } catch(IOException) { } // still open
        } catch(Exception) { }
    }
    static List<Process> Former() {
        var found=new List<Process>();
        foreach(var p in Process.GetProcessesByName("AI-TUN-Guard")) try {
            if(String.Equals(p.MainModule.FileName,FormerWindow,StringComparison.OrdinalIgnoreCase)) found.Add(p); else p.Dispose();
        } catch(Exception) { p.Dispose(); } // it just closed
        return found;
    }
    // An open window keeps its file in use. Windows still allows renaming it.
    static string Aside() {
        if(!File.Exists(Window)) return null;
        string name=Window+"."+DateTime.UtcNow.Ticks+".old";
        File.Move(Window,name);
        return name;
    }
    static void Repair() {
        if(!File.Exists(Service) || !File.Exists(Window)) { Install(); return; }
        Call(Service,"repair");
        Register();
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern void SHChangeNotify(int what,uint how,string path,IntPtr none);
    static string Shortcut(string name) {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),name+".lnk");
    }
    // Start menu and Windows Settings. The service program removes both.
    static void Register() {
        var type=Type.GetTypeFromProgID("WScript.Shell");
        dynamic shell=Activator.CreateInstance(type);
        dynamic link=shell.CreateShortcut(Shortcut(MainWindow.Product));
        link.TargetPath=Window;
        link.IconLocation=Window+",0";
        link.Save();
        // Windows may have looked while the file was being replaced, and would keep showing a blank page.
        foreach(string path in new[] { Window,Shortcut(MainWindow.Product) }) SHChangeNotify(0x2000,0x1005,path,IntPtr.Zero); // item updated, path, wait
        SHChangeNotify(0x08000000,0x1000,null,IntPtr.Zero); // all icons: the taskbar keeps its own copy
        using(var key=Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AILatch")) {
            key.SetValue("DisplayName",MainWindow.Product);
            key.SetValue("DisplayIcon",Window);
            key.SetValue("DisplayVersion",new Version(FileVersionInfo.GetVersionInfo(Window).FileVersion).ToString(3)); // not of this file, a repair may come from another one
            key.SetValue("Publisher",MainWindow.Product);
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
    // Only after the new protection is confirmed active.
    static void Retire() {
        if(!LegacyPresent) return;
        var current=State.Read();
        if(current.Kind!=Kind.Protected || current.Limited || current.FamilyProblem)
            throw new IOException("The new protection is not confirmed yet");
        // Every program it still blocks must already be covered here.
        var programs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        dynamic firewall=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
        foreach(dynamic rule in firewall.Rules)
            if((string)rule.Grouping=="AI-TUN-Guard" && File.Exists((string)rule.ApplicationName))
                programs.Add((string)rule.ApplicationName);
        var rest=new List<string>(programs);
        for(int i=0;i<rest.Count;i+=40)
            Call(Service,"plan \""+String.Join("\" \"",rest.GetRange(i,Math.Min(40,rest.Count-i)))+"\"");
        Call(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+Path.Combine(Legacy,"AiTunGuard.ps1")+"\" -Action uninstall");
    }
}
