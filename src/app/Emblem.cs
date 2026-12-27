// The mark of AI Latch: a hexagon in two halves that latch around a core. The line is an eighth
// of the width, the core three eighths, the slit half a line, so common icon sizes fall on whole
// pixels. The shape never changes. Only the core does: green is protected, red wants a look, and
// the colour of the line says nothing. Used for the program icon at build time, and by the
// window, the taskbar and the tray.
using System;
using System.Drawing;
using System.Drawing.Drawing2D;

static class Emblem {
    public static readonly Color Good=Color.FromArgb(48,209,88),Ink=Color.FromArgb(38,38,41);
    // One curve without joins between straight and round. Side is the distance to a flat side.
    const double Firm=20;
    static readonly double Tall=Math.Pow(2*Math.Pow(Math.Cos(Math.PI/6),Firm),-1/Firm);
    static PointF At(double angle,double side) {
        double sum=0;
        for(int i=0;i<3;i++) sum+=Math.Pow(Math.Abs(Math.Cos(angle-i*Math.PI/3)),Firm);
        double r=side*Math.Pow(sum,-1/Firm);
        return new PointF((float)(r*Math.Cos(angle)),(float)(r*Math.Sin(angle)));
    }
    static PointF[] Half(double side,double inner,double slit) {
        const int Steps=90;
        var points=new PointF[2*Steps+2];
        double outer=Math.Acos(slit/(side*Tall)),within=Math.Acos(slit/(inner*Tall));
        for(int i=0;i<=Steps;i++) {
            points[i]=At(outer*(2.0*i/Steps-1),side);
            points[2*Steps+1-i]=At(within*(2.0*i/Steps-1),inner);
        }
        // Both ends are upright.
        points[0].X=points[Steps].X=points[Steps+1].X=points[2*Steps+1].X=(float)slit;
        return points;
    }
    // Drawn on a square of 256 units. Pixels is the size on the screen. The program icon cannot
    // follow the taskbar, so it is white inside with a thin white edge, which shows on a dark one.
    public static void Draw(Graphics g,float pixels,Color line,Color core,bool edged=false) {
        float unit=256/pixels,edge=edged?Math.Max(6,unit*.8f):0;
        double side=(127-edge)/Tall,width=32,slit=8;
        if(pixels<=64 && pixels%2==0) {
            double whole=Math.Floor(side/unit+.5)*unit;
            if(whole*Tall<=128.5-edge) side=whole;
            width=Math.Floor(width/unit+.5)*unit;
            slit=Math.Max(1,Math.Floor(slit/unit+.49))*unit;
        }
        const float dot=48;
        g.TranslateTransform(128,128);
        var half=Half(side,side-width,slit);
        using(var fill=new SolidBrush(line))
        using(var state=new SolidBrush(core)) {
            if(edged) {
                var all=new PointF[180];
                for(int i=0;i<all.Length;i++) all[i]=At(i*Math.PI/90,side+edge);
                g.FillPolygon(Brushes.White,all);
            }
            for(int i=0;i<2;i++) { g.FillPolygon(fill,half); g.ScaleTransform(-1,1); }
            g.FillEllipse(state,-dot,-dot,2*dot,2*dot);
        }
    }
}
