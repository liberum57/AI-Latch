using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

// Standard native controls for keyboard and screen reader support. The only
// custom paint is the status artwork, row accents and their backgrounds.
static class Look {
    public static readonly Color Ink=Color.FromArgb(23,41,43),Muted=Color.FromArgb(76,96,100),
        Green=Color.FromArgb(0,109,96),Red=Color.FromArgb(167,51,45),Amber=Color.FromArgb(141,82,0),
        Blue=Color.FromArgb(48,87,148),Line=Color.FromArgb(224,232,232);
    public static Color Tint(Color c,int percent) {
        return Color.FromArgb(255-(255-c.R)*percent/100,255-(255-c.G)*percent/100,255-(255-c.B)*percent/100);
    }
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
    public static void Symbol(Graphics g,Rectangle rect,Color tone,int index) {
        var state=g.Save();
        g.TranslateTransform(rect.Left,rect.Top);
        g.ScaleTransform(rect.Width/32f,rect.Height/32f);
        using(var pen=new Pen(tone,1.9f))
        using(var fill=new SolidBrush(Tint(tone,10)))
        using(var tile=Rounded(new RectangleF(0,0,32,32),8)) {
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

sealed class Banner : Panel {
    Kind kind;
    Color tone;
    public Banner() { DoubleBuffered=true; }
    public void Set(Kind k,Color c) {
        if(kind==k && tone==c) return;
        kind=k; tone=c; Invalidate();
    }
    protected override void OnPaintBackground(PaintEventArgs e) {
        var g=e.Graphics;
        g.Clear(Color.White);
        g.SmoothingMode=SmoothingMode.AntiAlias;
        float unit=Height/136f;
        using(var shape=Look.Rounded(new RectangleF(0,0,Width,Height),13*unit))
        using(var wash=new LinearGradientBrush(ClientRectangle,Look.Tint(tone,13),Look.Tint(tone,4),10f))
            g.FillPath(wash,shape);
        g.ScaleTransform(unit,unit);
        g.TranslateTransform(68,68);
        using(var dotted=new Pen(Color.FromArgb(85,tone),1.5f))
        using(var disc=new SolidBrush(Color.FromArgb(22,tone)))
        using(var brush=new LinearGradientBrush(new Point(-27,-35),new Point(30,29),Look.Tint(tone,80),tone))
        using(var shield=new GraphicsPath())
        using(var pen=new Pen(Color.White,5)) {
            dotted.DashPattern=new float[]{1,3};
            g.DrawEllipse(dotted,-51,-51,102,102);
            g.FillEllipse(disc,-44,-44,88,88);
            shield.AddLine(-29,-25,0,-36);
            shield.AddLine(0,-36,29,-25);
            shield.AddBezier(29,-25,29,11,23,23,0,35);
            shield.AddBezier(0,35,-23,23,-29,11,-29,-25);
            g.FillPath(brush,shield);
            pen.StartCap=pen.EndCap=LineCap.Round;
            pen.LineJoin=LineJoin.Round;
            if(kind==Kind.Protected) g.DrawLines(pen,new[]{new Point(-14,-2),new Point(-4,8),new Point(15,-13)});
            else if(kind==Kind.Paused || kind==Kind.Waiting || kind==Kind.Manual) {
                g.DrawLine(pen,-7,-13,-7,8); g.DrawLine(pen,7,-13,7,8);
            } else if(kind==Kind.Fault || kind==Kind.Stopped) {
                g.DrawLine(pen,0,-16,0,0); g.DrawLine(pen,0,10,0,11);
            } else {
                g.DrawLine(pen,0,-16,0,10); g.DrawLine(pen,-13,-3,13,-3);
            }
        }
        g.ResetTransform();
    }
}

sealed class GuardButton : Button {
    public bool? Switch;
    public bool Pause;
    bool hovered;
    protected override void OnMouseEnter(EventArgs e) { hovered=true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { hovered=false; base.OnMouseLeave(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e) {
        var g=e.Graphics;
        float u=Height/36f;
        g.SmoothingMode=SmoothingMode.AntiAlias;
        g.Clear(Color.White);
        Color paper=Enabled?hovered?FlatAppearance.MouseOverBackColor:BackColor:Look.Tint(Look.Muted,9);
        var box=ClientRectangle;
        using(var shape=Look.Rounded(new RectangleF(1,1,Width-2,Height-2),8*u))
        using(var fill=new SolidBrush(paper))
        using(var edge=new Pen(FlatAppearance.BorderColor,Math.Max(1,u))) {
            g.FillPath(fill,shape);
            if(FlatAppearance.BorderSize>0) g.DrawPath(edge,shape);
        }
        if(Switch.HasValue) {
            float x=Width-47*u,y=9*u;
            using(var shape=Look.Rounded(new RectangleF(x,y,34*u,18*u),9*u))
            using(var fill=new SolidBrush(Switch.Value && Enabled?Look.Green:Look.Muted)) {
                g.FillPath(fill,shape);
                g.FillEllipse(Brushes.White,x+(Switch.Value?18.5f:2.5f)*u,y+2.5f*u,13*u,13*u);
            }
            box.Width-=(int)(46*u);
        }
        if(Pause) {
            using(var p=new Pen(Look.Muted,2.5f*u)) {
                g.DrawLine(p,22*u,12*u,22*u,24*u);
                g.DrawLine(p,27*u,12*u,27*u,24*u);
            }
            box.X+=(int)(20*u); box.Width-=box.X;
        }
        TextRenderer.DrawText(g,Text,Font,box,Enabled?ForeColor:Look.Muted,
            TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix);
        if(Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g,Rectangle.Inflate(ClientRectangle,-4,-4));
    }
}

sealed class AppRow : Button {
    static readonly Color[] Accents={Look.Green,Color.FromArgb(184,73,34),Color.FromArgb(71,92,210),Color.FromArgb(107,66,164)};
    public int Index;
    public string Status="",More="";
    public Color Tone=Look.Green;
    public bool Expanded;
    public AppRow() {
        DoubleBuffered=true;
        FlatStyle=FlatStyle.Flat; FlatAppearance.BorderSize=0;
        ForeColor=Look.Ink; BackColor=Color.White;
        UseMnemonic=false; Cursor=Cursors.Hand;
    }
    protected override void OnPaint(PaintEventArgs e) {
        var g=e.Graphics;
        float u=Width/598f;
        int h=(int)(49*u);
        g.Clear(Expanded || (Visible && ClientRectangle.Contains(PointToClient(MousePosition)))?Look.Tint(Look.Green,4):Color.White);
        g.SmoothingMode=SmoothingMode.AntiAlias;
        int sz=(int)(31*u);
        Look.Symbol(g,new Rectangle((int)(4*u),(h-sz)/2,sz,sz),Accents[Index],Index);
        var flags=TextFormatFlags.NoPrefix|TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis|TextFormatFlags.SingleLine;
        TextRenderer.DrawText(g,Text,Font,new Rectangle((int)(45*u),0,Width/2,h),ForeColor,flags);
        var box=new Rectangle(Width/2,0,Width/2-(int)(27*u),h);
        TextRenderer.DrawText(g,Status,Parent.Font,box,Tone,flags|TextFormatFlags.Right);
        using(var p=new Pen(Look.Muted,1.5f*u)) {
            float x=Width-12*u,y=h/2f;
            g.TranslateTransform(x,y);
            if(Expanded) g.RotateTransform(90);
            g.DrawLines(p,new[]{new PointF(-2*u,-4*u),new PointF(2*u,0),new PointF(-2*u,4*u)});
            g.ResetTransform();
            p.Color=Look.Line;
            g.DrawLine(p,0,Height-1,Width,Height-1);
        }
        if(Expanded)
            TextRenderer.DrawText(g,More,Parent.Font,new Rectangle((int)(45*u),h,Width-(int)(53*u),Height-h),
                Look.Muted,TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix);
        if(Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g,ClientRectangle);
    }
}
