// Build-time artwork. Render every size from curves, including the small taskbar mark.
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

static class IconArt {
    static byte[] Image(int size) {
        using(var bitmap=new Bitmap(size,size,PixelFormat.Format32bppArgb))
        using(var g=Graphics.FromImage(bitmap))
        using(var stream=new MemoryStream()) {
            g.SmoothingMode=SmoothingMode.AntiAlias;
            g.PixelOffsetMode=PixelOffsetMode.Half;
            g.ScaleTransform(size/256f,size/256f);
            Emblem.Draw(g,size,Emblem.Ink,Emblem.Ink,true);
            bitmap.Save(stream,ImageFormat.Png);
            return stream.ToArray();
        }
    }
    static void Main(string[] args) {
        int[] sizes={16,20,24,32,40,48,64,96,128,256};
        byte[][] images=Array.ConvertAll(sizes,Image);
        using(var output=new BinaryWriter(File.Create(args[0]))) {
            output.Write((short)0);
            output.Write((short)1);
            output.Write((short)sizes.Length);
            int offset=6+16*sizes.Length;
            for(int i=0;i<sizes.Length;++i) {
                output.Write((byte)sizes[i]);
                output.Write((byte)sizes[i]);
                output.Write((short)0);
                output.Write((short)1);
                output.Write((short)32);
                output.Write(images[i].Length);
                output.Write(offset);
                offset+=images[i].Length;
            }
            foreach(byte[] image in images) output.Write(image);
        }
        if(args.Length>1) File.WriteAllBytes(args[1],Image(512));
    }
}
