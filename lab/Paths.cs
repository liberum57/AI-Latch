using System;
using System.IO;
using System.Text;

class Paths {
    static void Main() {
        Console.OutputEncoding=new UTF8Encoding(false);
        var test=Path.GetFullPath(@"AI Suite\SharedRuntime.exe");
        Console.WriteLine(PathRules.ForPrivate(new[]{test})[0]);
    }
}
