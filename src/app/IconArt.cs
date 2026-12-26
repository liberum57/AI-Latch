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
        using(var shield=new GraphicsPath())
        using(var background=new LinearGradientBrush(new Point(28,28),new Point(200,221),
            Color.FromArgb(5,195,164),Color.FromArgb(0,67,80)))
        using(var highlight=new LinearGradientBrush(new Point(180,14),new Point(120,200),
            Color.FromArgb(75,165,255,226),Color.FromArgb(0,165,255,226)))
        using(var edge=new Pen(Color.FromArgb(68,0,60,71),3))
        using(var tick=new Pen(Color.White,size<25?26:23))
        using(var stream=new MemoryStream()) {
            g.SmoothingMode=SmoothingMode.AntiAlias;
            g.PixelOffsetMode=PixelOffsetMode.Half;
            g.ScaleTransform(size/256f,size/256f);
            shield.StartFigure();
            shield.AddBezier(114,11,124,7,132,7,142,11);
            shield.AddLine(142,11,218,40);
            shield.AddBezier(218,40,230,45,233,50,233,65);
            shield.AddBezier(233,65,233,155,210,207,141,244);
            shield.AddBezier(141,244,132,249,124,249,115,244);
            shield.AddBezier(115,244,46,207,23,155,23,65);
            shield.AddBezier(23,65,23,50,26,45,38,40);
            shield.CloseFigure();
            g.FillPath(background,shield);
            g.SetClip(shield);
            g.FillPolygon(highlight,new[]{new Point(21,0),new Point(250,0),
                new Point(249,53),new Point(24,179)});
            using(var shade=new SolidBrush(Color.FromArgb(45,0,46,70)))
                g.FillPolygon(shade,new[]{new Point(111,170),new Point(194,90),
                    new Point(260,151),new Point(260,284),new Point(111,284)});
            g.ResetClip();
            g.DrawPath(edge,shield);
            tick.LineJoin=LineJoin.Round;
            tick.StartCap=tick.EndCap=LineCap.Round;
            g.DrawLines(tick,new[]{new Point(75,126),new Point(111,161),new Point(183,87)});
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
