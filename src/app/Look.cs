using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

sealed class Theme {
    public bool Dark;
    public Color Back,Card,Ink,Muted,Faint,Line,Pill,Button,Track,Red,Green,Orange;
    static Color C(int rgb) { return Color.FromArgb(255,(rgb>>16)&255,(rgb>>8)&255,rgb&255); }
    public static readonly Theme Light=new Theme { Back=C(0xF5F5F7),Card=C(0xFFFFFF),Ink=C(0x1D1D1F),Muted=C(0x6E6E73),
        Faint=C(0x7A7A80),Line=C(0xE8E8ED),Pill=C(0xE6E6EB),Button=C(0xEFEFF2),Track=C(0xD5D5DA),
        Red=C(0xD70015),Green=C(0x1E8E3E),Orange=C(0xC25E00) };
    public static readonly Theme Night=new Theme { Dark=true,Back=C(0x1C1C1E),Card=C(0x2C2C2E),Ink=C(0xF5F5F7),Muted=C(0xA1A1A6),
        Faint=C(0x98989D),Line=C(0x3A3A3C),Pill=C(0x3A3A3C),Button=C(0x3F3F43),Track=C(0x5A5A5E),
        Red=C(0xFF6961),Green=C(0x30D158),Orange=C(0xFF9F0A) };
}
enum Mark { None, Good, Warn, Bad, Off } // confirmed, differs, clearly wrong, unknown

interface IZoom { float Zoom { get; } }

static class Look {
    public static readonly Color Blue=Color.FromArgb(0,113,227),Green=Color.FromArgb(52,199,89),DeepGreen=Color.FromArgb(18,161,80),
        Red=Color.FromArgb(255,69,58),DeepRed=Color.FromArgb(200,30,30),Amber=Color.FromArgb(255,159,10),DeepAmber=Color.FromArgb(240,120,0),
        Gray=Color.FromArgb(167,167,173),DeepGray=Color.FromArgb(124,124,130),Brand=Color.FromArgb(5,195,164),DeepBrand=Color.FromArgb(0,67,80);
    static readonly Color[] Accents={DeepGreen,Color.FromArgb(184,73,34),Color.FromArgb(71,92,210),Color.FromArgb(107,66,164)};
    public static Theme Now=Theme.Light;
    public static Color Accented { get { return Now.Dark?Color.FromArgb(64,156,255):Blue; } }
    public static float Scale=1;
    // Windows are zoomed independently. Called before painting or placing anything.
    public static void Of(Control c) { var w=c.FindForm() as IZoom; if(w!=null) Scale=w.Zoom; }
    static readonly string Text=First("MiSans","Microsoft YaHei UI","Segoe UI"),Icons=First("Segoe Fluent Icons","Segoe MDL2 Assets");
    static readonly Dictionary<string,Font> fonts=new Dictionary<string,Font>();
    static string First(params string[] names) {
        foreach(var name in names) try { using(new FontFamily(name)) return name; } catch(ArgumentException) { }
        return "Arial";
    }
    public static Font Face(float size,bool bold,bool icon=false) {
        string key=size+(bold?"b":"")+(icon?"i":"");
        Font font;
        if(!fonts.TryGetValue(key,out font))
            fonts[key]=font=new Font(icon?Icons:Text,size,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);
        return font;
    }
    public static Color Accent(int index) { return Accents[index]; }
    public static GraphicsPath Rounded(RectangleF rect,float r) {
        float d=2*r;
        var p=new GraphicsPath();
        p.AddArc(rect.X,rect.Y,d,d,180,90);
        p.AddArc(rect.Right-d,rect.Y,d,d,270,90);
        p.AddArc(rect.Right-d,rect.Bottom-d,d,d,0,90);
        p.AddArc(rect.X,rect.Bottom-d,d,d,90,90);
        p.CloseFigure();
        return p;
    }
    // Used only when the application has no icon in the Start menu.
    public static void Symbol(Graphics g,RectangleF rect,Color tone,int index) {
        var state=g.Save();
        g.TranslateTransform(rect.Left,rect.Top);
        g.ScaleTransform(rect.Width/32f,rect.Height/32f);
        using(var pen=new Pen(tone,1.9f))
        using(var fill=new SolidBrush(Color.FromArgb(26,tone)))
        using(var tile=Rounded(new RectangleF(0,0,32,32),7.5f)) {
            g.FillPath(fill,tile);
            pen.StartCap=pen.EndCap=LineCap.Round;
            pen.LineJoin=LineJoin.Round;
            switch(index) {
            case 0:
                using(var box=Rounded(new RectangleF(6,8,20,16),3)) g.DrawPath(pen,box);
                g.DrawLines(pen,new[]{new Point(11,13),new Point(14,16),new Point(11,19)});
                g.DrawLine(pen,17,19,21,19);
                break;
            case 1:
                g.TranslateTransform(16,16);
                for(int n=0;n<8;++n) { g.DrawLine(pen,0,-10,0,10); g.RotateTransform(22.5f); }
                break;
            case 2:
                using(var mark=new GraphicsPath())
                using(var brush=new SolidBrush(tone)) {
                    mark.AddBezier(16,4,17,12,20,15,28,16);
                    mark.AddBezier(28,16,20,17,17,20,16,28);
                    mark.AddBezier(16,28,15,20,12,17,4,16);
                    mark.AddBezier(4,16,12,15,15,12,16,4);
                    g.FillPath(brush,mark);
                }
                break;
            default:
                pen.Width=2.8f;
                g.DrawBezier(pen,6,23,11,23,12,9,16,9);
                g.DrawBezier(pen,16,9,20,9,21,23,26,23);
                pen.Width=1.7f;
                g.DrawArc(pen,12,17,8,9,200,140);
                break;
            }
        }
        g.Restore(state);
    }
}

// Draws in the units of a 96 dpi window. Everything on screen goes through here.
sealed class Sketch {
    public readonly Graphics G;
    readonly Theme t=Look.Now;
    public Sketch(Graphics g) {
        G=g;
        g.SmoothingMode=SmoothingMode.AntiAlias;
        g.InterpolationMode=InterpolationMode.HighQualityBicubic;
        g.PixelOffsetMode=PixelOffsetMode.HighQuality;
        g.TextRenderingHint=TextRenderingHint.AntiAlias;
        g.ScaleTransform(Look.Scale,Look.Scale);
    }
    public void Fill(float x,float y,float w,float h,float r,Color c) {
        using(var p=Look.Rounded(new RectangleF(x,y,w,h),r)) using(var b=new SolidBrush(c)) G.FillPath(b,p);
    }
    // The soft shadow is by far the slowest thing to draw. It is drawn once, as a small
    // tile, and then only copied: corners as they are, edges stretched, the middle filled.
    static Bitmap tile;
    static float tileScale;
    static Theme tileTheme;
    static int outer,corner;
    static void Tile(float z,Theme t) {
        if(tile!=null) tile.Dispose();
        tileScale=z; tileTheme=t;
        outer=(int)Math.Ceiling(18*z); corner=outer+(int)Math.Ceiling(20*z);
        int size=2*corner+1;
        float inner=size-2*outer;
        tile=new Bitmap(size,size,PixelFormat.Format32bppPArgb);
        using(var g=Graphics.FromImage(tile)) {
            g.SmoothingMode=SmoothingMode.AntiAlias;
            g.PixelOffsetMode=PixelOffsetMode.HighQuality;
            Action<float,float,float,Color> fill=(grow,down,r,color)=> {
                using(var p=Look.Rounded(new RectangleF(outer-grow*z,outer+(down-grow)*z,inner+2*grow*z,inner+2*grow*z),r*z))
                using(var b=new SolidBrush(color)) g.FillPath(b,p);
            };
            if(!t.Dark) {
                for(float i=12.6f;i>.5f;i-=.9f) fill(i,4,18+i,Color.FromArgb(1,0,0,0));
                fill(.5f,0,18.5f,Color.FromArgb(10,0,0,0));
            }
            fill(0,0,18,t.Card);
        }
    }
    public void Card(float x,float y,float w,float h) {
        if(tile==null || tileScale!=Look.Scale || tileTheme!=t) Tile(Look.Scale,t);
        float z=Look.Scale;
        var keep=G.Save();
        float[] m;
        using(var now=G.Transform) m=now.Elements;
        G.ResetTransform();
        G.InterpolationMode=InterpolationMode.NearestNeighbor;
        G.PixelOffsetMode=PixelOffsetMode.Half;
        G.SmoothingMode=SmoothingMode.None;
        int left=(int)Math.Round(m[4]+x*z),top=(int)Math.Round(m[5]+y*z),right=(int)Math.Round(m[4]+(x+w)*z),bottom=(int)Math.Round(m[5]+(y+h)*z),k=corner;
        int[] to={left-outer,left-outer+k,right+outer-k,right+outer},down={top-outer,top-outer+k,bottom+outer-k,bottom+outer},from={0,k,k+1,2*k+1};
        for(int row=0;row<3;row++) for(int column=0;column<3;column++) {
            var area=Rectangle.FromLTRB(to[column],down[row],to[column+1],down[row+1]);
            if(row==1 && column==1) { using(var b=new SolidBrush(t.Card)) G.FillRectangle(b,area); }
            else G.DrawImage(tile,area,from[column],from[row],from[column+1]-from[column],from[row+1]-from[row],GraphicsUnit.Pixel);
        }
        G.Restore(keep);
    }
    public void Line(float x1,float y1,float x2,float y2) { using(var p=new Pen(t.Line,1)) G.DrawLine(p,x1,y1,x2,y2); }
    static StringFormat Format(int align) {
        return new StringFormat(StringFormat.GenericTypographic) { LineAlignment=StringAlignment.Center,Trimming=StringTrimming.EllipsisCharacter,
            Alignment=align==0?StringAlignment.Near:align==1?StringAlignment.Center:StringAlignment.Far };
    }
    // One line around y. align: 0 starts at x, 1 centred on x, 2 ends at x.
    public void Text(string s,float x,float y,float size,Color c,bool bold=false,int align=0,float width=640) {
        float left=align==0?x:align==1?x-width/2:x-width;
        using(var b=new SolidBrush(c)) using(var f=Format(align)) {
            f.FormatFlags|=StringFormatFlags.NoWrap;
            G.DrawString(s,Look.Face(size,bold),b,new RectangleF(left,y-size,width,size*2),f);
        }
    }
    public void Wrap(string s,float x,float y,float width,float height,float size,Color c) {
        using(var b=new SolidBrush(c)) using(var f=Format(0)) {
            f.LineAlignment=StringAlignment.Near;
            G.DrawString(s,Look.Face(size,false),b,new RectangleF(x,y,width,height),f);
        }
    }
    public float Width(string s,float size,bool bold=false) {
        using(var f=Format(0)) return G.MeasureString(s,Look.Face(size,bold),1000,f).Width;
    }
    public void Glyph(int code,float x,float y,float size,Color c) {
        using(var b=new SolidBrush(c)) using(var f=Format(1))
            G.DrawString(((char)code).ToString(),Look.Face(size,false,true),b,new RectangleF(x-size,y-size,2*size,2*size),f);
    }
    static Pen Round(Color c,float width) {
        return new Pen(c,width) { StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round };
    }
    public void Shield(float x,float y,float size,Color light,Color deep,bool tick) {
        var keep=G.Save();
        G.TranslateTransform(x,y);
        G.ScaleTransform(size/256f,size/256f);
        using(var p=new GraphicsPath())
        using(var fill=new LinearGradientBrush(new PointF(60,0),new PointF(190,256),light,deep))
        using(var pen=Round(Color.White,22)) {
            p.AddBezier(114,11,124,7,132,7,142,11); p.AddLine(142,11,218,40);
            p.AddBezier(218,40,230,45,233,50,233,65); p.AddBezier(233,65,233,155,210,207,141,244);
            p.AddBezier(141,244,132,249,124,249,115,244); p.AddBezier(115,244,46,207,23,155,23,65);
            p.AddBezier(23,65,23,50,26,45,38,40);
            p.CloseFigure();
            G.FillPath(fill,p);
            if(tick) G.DrawLines(pen,new[]{new Point(78,128),new Point(113,162),new Point(181,90)});
            else { G.DrawLine(pen,128,78,128,140); G.DrawLine(pen,128,181,128,182); }
        }
        G.Restore(keep);
    }
    public void Badge(float x,float y,Color tone,Mark mark,float size=18) {
        float u=size/18;
        using(var disc=new SolidBrush(tone)) G.FillEllipse(disc,x-9*u,y-9*u,size,size);
        using(var p=Round(Color.White,2*u)) {
            if(mark==Mark.Good) G.DrawLines(p,new[]{new PointF(x-3.8f*u,y+.3f*u),new PointF(x-1*u,y+3*u),new PointF(x+4*u,y-3*u)});
            else if(mark==Mark.Bad || mark==Mark.Warn) { G.DrawLine(p,x,y-4.2f*u,x,y+.8f*u); G.DrawLine(p,x,y+4.2f*u,x,y+4.3f*u); }
            else G.DrawLine(p,x-3.8f*u,y,x+3.8f*u,y);
        }
    }
    public void Badge(float x,float y,Mark mark) {
        if(mark!=Mark.None) Badge(x,y,mark==Mark.Good?Look.Green:mark==Mark.Warn?Look.Amber:mark==Mark.Bad?Look.Red:Look.Gray,mark);
    }
    public void Link(float a,float b,float y,Color tone,bool broken) {
        using(var p=Round(broken?Color.FromArgb(120,tone):tone,3)) {
            if(!broken) { G.DrawLine(p,a,y,b,y); return; }
            float m=(a+b)/2;
            G.DrawLine(p,a,y,m-18,y); G.DrawLine(p,m+18,y,b,y);
            using(var disc=new SolidBrush(tone)) G.FillEllipse(disc,m-10,y-10,20,20);
            using(var x=Round(Color.White,2.2f)) {
                G.DrawLine(x,m-3.6f,y-3.6f,m+3.6f,y+3.6f); G.DrawLine(x,m+3.6f,y-3.6f,m-3.6f,y+3.6f);
            }
        }
    }
    // Careful scaling is slow as well, so each size is kept.
    void Sized(AppIcon icon,float x,float y,float size) {
        int px=Math.Max(1,(int)Math.Round(size*Look.Scale));
        var small=icon.At(px);
        var keep=G.Save();
        float[] m;
        using(var now=G.Transform) m=now.Elements;
        G.ResetTransform();
        G.InterpolationMode=InterpolationMode.NearestNeighbor;
        G.PixelOffsetMode=PixelOffsetMode.Half;
        G.DrawImage(small,new Rectangle((int)Math.Round(m[4]+x*Look.Scale),(int)Math.Round(m[5]+y*Look.Scale),px,px),0,0,px,px,GraphicsUnit.Pixel);
        G.Restore(keep);
    }
    public void App(int index,float x,float y,float size) {
        var icon=AppIcons.Apps[index];
        if(icon!=null && !icon.Bare) { Sized(icon,x,y,size); return; }
        // Bare logos share a white tile, so black ones stay visible in the dark theme.
        Fill(x,y,size,size,size*.235f,Color.White);
        if(!t.Dark) using(var p=Look.Rounded(new RectangleF(x,y,size,size),size*.235f))
            using(var edge=new Pen(Color.FromArgb(28,0,0,0),Math.Max(.5f,size/50))) G.DrawPath(edge,p);
        float m=size*.16f;
        if(icon!=null) Sized(icon,x+m,y+m,size-2*m);
        else Look.Symbol(G,new RectangleF(x,y,size,size),Look.Accent(index),index);
    }
    public void Clash(float x,float y,float size,bool on) {
        var icon=AppIcons.Clash;
        if(icon==null) {
            Fill(x,y,size,size,size/2,on?Look.Blue:Look.Gray);
            Text("C",x+size/2,y+size/2,size*.5f,Color.White,true,1,size);
            return;
        }
        if(on) { Sized(icon,x,y,size); return; }
        using(var fade=new ImageAttributes()) {
            fade.SetColorMatrix(new ColorMatrix(new[]{new[]{.3f,.3f,.3f,0,0},new[]{.59f,.59f,.59f,0,0},
                new[]{.11f,.11f,.11f,0,0},new[]{0,0,0,.45f,0},new float[]{0,0,0,0,1}}));
            G.DrawImage(icon.Image,new[]{new PointF(x,y),new PointF(x+size,y),new PointF(x,y+size)},
                new RectangleF(0,0,icon.Image.Width,icon.Image.Height),GraphicsUnit.Pixel,fade);
        }
    }
    public void Focus(float w,float h,float r) {
        using(var p=Look.Rounded(new RectangleF(1.5f,1.5f,w-3,h-3),r)) using(var ring=new Pen(Look.Blue,2)) G.DrawPath(ring,p);
    }
}

sealed class Canvas : Panel {
    public Canvas() { DoubleBuffered=true; }
}

// Standard controls underneath, so keyboard and screen readers work as usual.
enum Style { Plain, Main, Danger }

sealed class Pill : Button {
    public Style Style;
    public bool Pause;
    bool over;
    public Pill() { DoubleBuffered=true; UseMnemonic=false; Cursor=Cursors.Hand; FlatStyle=FlatStyle.Flat; }
    protected override void OnMouseEnter(EventArgs e) { over=true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { over=false; base.OnMouseLeave(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        var t=Look.Now;
        var s=new Sketch(e.Graphics);
        float w=Width/Look.Scale,h=Height/Look.Scale;
        e.Graphics.Clear(BackColor);
        bool main=Style==Style.Main;
        Color paper=main?Look.Blue:t.Button,ink=main?Color.White:Style==Style.Danger?t.Red:t.Ink;
        if(!Enabled) { paper=t.Button; ink=Look.Gray; }
        s.Fill(0,0,w,h,h/2,paper);
        if(over && Enabled) s.Fill(0,0,w,h,h/2,Color.FromArgb(main?28:14,t.Dark||main?Color.White:Color.Black));
        float size=h<30?12.5f:13.5f,x=w/2;
        if(Pause) {
            float wide=s.Width(Text,size)+18,left=(w-wide)/2;
            using(var p=new Pen(ink,2.7f) { StartCap=LineCap.Round,EndCap=LineCap.Round }) {
                e.Graphics.DrawLine(p,left+2,h/2-4,left+2,h/2+4); e.Graphics.DrawLine(p,left+8,h/2-4,left+8,h/2+4);
            }
            x+=9;
        }
        s.Text(Text,x,h/2,size,ink,main,1,w-14);
        if(Focused && ShowFocusCues) s.Focus(w,h,h/2-1.5f);
    }
}

sealed class NavItem : Button {
    public int Icon;
    public bool Selected;
    bool over;
    public NavItem() { DoubleBuffered=true; UseMnemonic=false; Cursor=Cursors.Hand; FlatStyle=FlatStyle.Flat; }
    protected override void OnMouseEnter(EventArgs e) { over=true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { over=false; base.OnMouseLeave(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        var t=Look.Now;
        var s=new Sketch(e.Graphics);
        float w=Width/Look.Scale,h=Height/Look.Scale;
        e.Graphics.Clear(BackColor);
        if(Selected || over) s.Fill(0,0,w,h,10,Selected?t.Pill:Color.FromArgb(110,t.Pill));
        s.Glyph(Icon,22,h/2+.5f,16,Selected?Look.Accented:t.Muted);
        s.Text(Text,42,h/2,14,t.Ink,Selected,0,w-48);
        if(Focused && ShowFocusCues) s.Focus(w,h,9);
    }
}

sealed class Toggle : CheckBox {
    readonly Timer slide=new Timer { Interval=10 };
    readonly System.Diagnostics.Stopwatch clock=new System.Diagnostics.Stopwatch();
    float at=-1,start; // 0 off, 1 on
    public Toggle() {
        DoubleBuffered=true; Cursor=Cursors.Hand; AutoSize=false;
        slide.Tick+=(s,e)=> {
            float part=Math.Min(1,clock.ElapsedMilliseconds/140f),left=1-part;
            at=start+((Checked?1:0)-start)*(1-left*left*left);
            if(part>=1) slide.Stop();
            Invalidate();
        };
    }
    protected override void OnCheckedChanged(EventArgs e) {
        if(IsHandleCreated && Visible && Motion.On) {
            start=at<0?Checked?0:1:at;
            clock.Restart(); slide.Start();
        } else { slide.Stop(); at=Checked?1:0; }
        base.OnCheckedChanged(e);
    }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        var s=new Sketch(e.Graphics);
        float w=Width/Look.Scale,h=Height/Look.Scale;
        if(at<0 || !slide.Enabled) at=Checked?1:0;
        e.Graphics.Clear(BackColor);
        s.Fill(3,3,w-6,h-6,(h-6)/2,Look.Now.Track);
        if(at>0) s.Fill(3,3,w-6,h-6,(h-6)/2,Color.FromArgb((int)(at*(Enabled?255:110)),Look.Green));
        using(var knob=new SolidBrush(Enabled?Color.White:Color.FromArgb(190,Color.White)))
            e.Graphics.FillEllipse(knob,5+at*(w-h),5,h-10,h-10);
        if(Focused && ShowFocusCues) s.Focus(w,h,h/2-1.5f);
    }
    protected override void Dispose(bool disposing) { if(disposing) slide.Dispose(); base.Dispose(disposing); }
}

// Follows "Animation effects" in Windows Settings.
static class Motion {
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool SystemParametersInfoW(int action,int size,out int value,int change);
    public static bool On { get { int on; return !SystemParametersInfoW(0x1042,0,out on,0) || on!=0; } }
}

// One part of a segmented choice.
sealed class Segment : RadioButton {
    readonly int index,count;
    public Segment(int index,int count) {
        this.index=index; this.count=count;
        DoubleBuffered=true; UseMnemonic=false; AutoSize=false; AutoCheck=false; TabStop=true; Cursor=Cursors.Hand;
    }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        var t=Look.Now;
        var s=new Sketch(e.Graphics);
        float w=Width/Look.Scale,h=Height/Look.Scale;
        e.Graphics.Clear(BackColor);
        s.Fill(-index*w,0,count*w,h,9,t.Button);
        if(Checked) s.Fill(2,2,w-4,h-4,7.5f,t.Dark?Color.FromArgb(99,99,102):Color.White);
        s.Text(Text,w/2,h/2,13,t.Ink,Checked,1,w-8);
        if(Focused && ShowFocusCues) s.Focus(w,h,8);
    }
}

sealed class Notice : Label {
    public float Fit(float width) {
        using(var g=CreateGraphics()) using(var f=new StringFormat(StringFormat.GenericTypographic)) {
            g.PageUnit=GraphicsUnit.Pixel;
            return Math.Min(210,g.MeasureString(Text,Look.Face(12.5f,false),(int)width-22,f).Height+22);
        }
    }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        e.Graphics.Clear(BackColor);
        var s=new Sketch(e.Graphics);
        float w=Width/Look.Scale,h=Height/Look.Scale;
        s.Fill(0,0,w,h,10,Look.Now.Pill);
        s.Wrap(Text,11,9,w-20,h-14,12.5f,Look.Now.Ink);
    }
}
