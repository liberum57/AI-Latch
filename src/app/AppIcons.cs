using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Threading;

// The real icons of the installed applications, read from the Start menu when the
// window opens. No third-party artwork is stored in this project.
sealed class AppIcon {
    public readonly Bitmap Image;
    public readonly bool Bare; // a logo without its own background
    readonly System.Collections.Generic.Dictionary<int,Bitmap> sizes=new System.Collections.Generic.Dictionary<int,Bitmap>();
    public Bitmap At(int size) { // only used while painting
        Bitmap small;
        if(sizes.TryGetValue(size,out small)) return small;
        if(sizes.Count>=6) { foreach(var old in sizes.Values) old.Dispose(); sizes.Clear(); } // the window was resized
        small=new Bitmap(size,size,PixelFormat.Format32bppPArgb);
        using(var g=Graphics.FromImage(small)) {
            g.InterpolationMode=System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode=System.Drawing.Drawing2D.PixelOffsetMode.HighQuality;
            g.DrawImage(Image,0,0,size,size);
        }
        return sizes[size]=small;
    }
    public AppIcon(Bitmap image) {
        Image=image;
        int clear=0;
        for(int i=0;i<10;i++) {
            int x=image.Width*(12+i*8)/100;
            if(image.GetPixel(x,image.Height*7/100).A<200) clear++;
            if(image.GetPixel(x,image.Height*93/100).A<200) clear++;
        }
        Bare=clear>4;
    }
}

static class AppIcons {
    public static readonly AppIcon[] Apps=new AppIcon[4]; // same order as the service report
    public static AppIcon Clash;

    static int Match(string name,string id) {
        if(id.Contains("_crx_")) return -1; // a web page saved as an application
        if(name=="ChatGPT" || name=="Codex") return 0;
        if(name=="Claude") return 1;
        if(name=="Gemini" || name=="Google Gemini") return 2;
        if(name.StartsWith("Antigravity",StringComparison.Ordinal)) return 3;
        if(name.IndexOf("clash",StringComparison.OrdinalIgnoreCase)>=0 ||
           name.IndexOf("mihomo",StringComparison.OrdinalIgnoreCase)>=0) return 4;
        return -1;
    }
    // The usual names. Asking for them takes a third of the time of a walk through the Start menu.
    static readonly string[] Usual={"0OpenAI.Codex_2p2nqsd0c76g0!App","0OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0!ChatGPT",
        "1Claude_pzs8sxrjxfjjc!Claude","1com.squirrel.AnthropicClaude.claude","2com.google.gemini.windows",
        "3electron.app.Antigravity","4io.github.clash-verge-rev.clash-verge-rev"};
    static readonly ManualResetEvent usual=new ManualResetEvent(false);
    static bool Complete { get { return Clash!=null && Array.IndexOf(Apps,null)<0; } }
    // Started before the window, so that its first picture normally has the real icons.
    public static void Start() {
        var worker=new Thread(Load) { IsBackground=true };
        worker.SetApartmentState(ApartmentState.STA);
        worker.Start();
    }
    public static event Action Found; // everything is read, on the loading thread
    public static void Wait(int milliseconds) { usual.WaitOne(milliseconds); }
    static void Take(int index,string id) {
        if((index==4?Clash:Apps[index])!=null) return;
        var image=Read(id);
        if(image==null) return;
        if(index==4) Clash=new AppIcon(image); else Apps[index]=new AppIcon(image);
    }
    // Needs a single-threaded apartment. Missing icons fall back to drawn symbols.
    public static void Load() {
        try { foreach(string known in Usual) Take(known[0]-'0',known.Substring(1)); }
        catch(Exception) { } // decoration only
        usual.Set();
        if(!Complete) try {
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
            foreach(dynamic item in shell.NameSpace("shell:AppsFolder").Items()) {
                string id=item.Path;
                int index=Match((string)item.Name,id);
                if(index>=0) Take(index,id);
            }
        } catch(Exception) { }
        var found=Found;
        if(found!=null) found();
    }

    [StructLayout(LayoutKind.Sequential)] struct Extent { public int Width,Height; }
    [StructLayout(LayoutKind.Sequential)] struct Section {
        public int Type,Width,Height,Stride; public short Planes,Depth; public IntPtr Bits;
    }
    [ComImport,Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IImageFactory { [PreserveSig] int GetImage(Extent size,int flags,out IntPtr bitmap); }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll",CharSet=CharSet.Unicode)]
    static extern int SHCreateItemFromParsingName(string path,IntPtr context,ref Guid type,
        [MarshalAs(UnmanagedType.Interface)] out IImageFactory item);
    [DllImport("gdi32.dll")] static extern int GetObject(IntPtr handle,int size,out Section section);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr handle);

    static Bitmap Read(string id) {
        IImageFactory item;
        IntPtr handle;
        var type=typeof(IImageFactory).GUID;
        if(SHCreateItemFromParsingName("shell:AppsFolder\\"+id,IntPtr.Zero,ref type,out item)!=0) return null;
        if(item.GetImage(new Extent { Width=256,Height=256 },4,out handle)!=0) return null; // icon, no thumbnail
        try {
            Section s;
            if(GetObject(handle,Marshal.SizeOf(typeof(Section)),out s)==0 || s.Depth!=32 || s.Bits==IntPtr.Zero ||
               s.Width<=0 || s.Height<=0) return null;
            var copy=new Bitmap(s.Width,s.Height,PixelFormat.Format32bppPArgb);
            var data=copy.LockBits(new Rectangle(0,0,s.Width,s.Height),ImageLockMode.WriteOnly,copy.PixelFormat);
            var row=new byte[s.Width*4];
            for(int y=0;y<s.Height;y++) { // stored bottom-up
                Marshal.Copy(IntPtr.Add(s.Bits,(s.Height-1-y)*s.Stride),row,0,row.Length);
                Marshal.Copy(row,0,IntPtr.Add(data.Scan0,y*data.Stride),row.Length);
            }
            copy.UnlockBits(data);
            return copy;
        } finally { DeleteObject(handle); }
    }
}
