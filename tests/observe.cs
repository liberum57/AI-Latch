using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;

class WatchCheck {
    static int Main() {
        var scratch=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),"GuardWatch-"+Guid.NewGuid().ToString("N")));
        var path=Path.Combine(scratch.FullName,"version.exe");
        try {
            using(var observer=new Observe()) {
                var add=typeof(Observe).GetMethod("TryWatch",BindingFlags.Instance|BindingFlags.NonPublic);
                add.Invoke(observer,new object[]{scratch.FullName, ""});
                var previous=observer.LastChange;
                var watch=Stopwatch.StartNew();
                File.WriteAllText(path,"synthetic fixture, never executed");
                while (observer.LastChange==previous && watch.ElapsedMilliseconds<5000) Thread.Sleep(20);
                if (observer.LastChange==previous) throw new Exception("No update notification");
                Console.WriteLine("Synthetic update event detected within {0} ms (not rule latency)",watch.ElapsedMilliseconds);
            }
            return 0;
        } finally {
            if(File.Exists(path)) File.Delete(path);
            scratch.Delete();
        }
    }
}
