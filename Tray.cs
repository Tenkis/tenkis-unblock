// The icon next to the clock, for people who chose "always on". It turns the background service on
// and off. It runs without administrator rights: the setup lets the people who use this computer
// start and stop the service, but not change it.
//
// Usage:
//   TenkisUnblockTray.exe           turn it on and show the icon (Start menu)
//   TenkisUnblockTray.exe /login    show the icon (Windows runs this when you sign in)
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

// Windows shows this name in notifications and in the list of startup apps.
[assembly: AssemblyTitle("Tenki's Unblock")]
[assembly: AssemblyProduct("Tenki's Unblock")]

public sealed class Tray : ApplicationContext
{
    const string Service = "TenkisUnblock", Title = "Tenki's Unblock";

    [DllImport("user32.dll")]
    static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")]
    static extern bool DestroyIcon(IntPtr icon);

    readonly EventWaitHandle opened, close;
    readonly NotifyIcon icon = new NotifyIcon();
    readonly ToolStripMenuItem status = new ToolStripMenuItem { Enabled = false }, turn = new ToolStripMenuItem(),
        autostart = new ToolStripMenuItem("Start with Windows"), report = new ToolStripMenuItem("Report a problem"),
        exit = new ToolStripMenuItem();
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 2000 };
    readonly Icon on, off;
    readonly ServiceController service = new ServiceController(Service);
    string busy;  // what is being done now

    [STAThread]
    public static void Main(string[] args)
    {
        bool login = args.Contains("/login");
        if (login && !StartsWithWindows) return;
        bool first;
        try
        {
            using (var opened = new EventWaitHandle(false, EventResetMode.AutoReset, "TenkisUnblockTrayOpen", out first))
            using (var close = new EventWaitHandle(false, EventResetMode.AutoReset, "TenkisUnblockTrayClose"))
            {
                if (!first) { opened.Set(); return; }  // the icon is already there
                SetProcessDPIAware();
                Application.EnableVisualStyles();
                Application.Run(new Tray(opened, close, login));
            }
        }
        catch (UnauthorizedAccessException) { }  // the icon is already there, opened as administrator
    }

    Tray(EventWaitHandle opened, EventWaitHandle close, bool login)
    {
        this.opened = opened;
        this.close = close;
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("TenkisUnblock.ico"))
            on = new Icon(s, SystemInformation.SmallIconSize);
        off = Gray(on);

        turn.Click += async (o, e) => { bool start = State() != ServiceControllerStatus.Running; if (await Turn(start) && start) Say("It is on. " + Restart); };
        autostart.Click += (o, e) => SetAutostart(!autostart.Checked);
        report.Click += (o, e) => Report();
        exit.Click += (o, e) => Exit();
        var menu = new ContextMenuStrip();
        menu.Items.AddRange(new ToolStripItem[] { status, turn, new ToolStripSeparator(), autostart, report, new ToolStripSeparator(), exit });
        menu.Opening += (o, e) => { autostart.Checked = StartsWithWindows; Update(); };
        icon.ContextMenuStrip = menu;
        // A left click opens the menu too. Windows Forms only does that for the right button.
        icon.MouseUp += (o, e) =>
        {
            if (e.Button == MouseButtons.Left)
                typeof(NotifyIcon).GetMethod("ShowContextMenu", BindingFlags.Instance | BindingFlags.NonPublic).Invoke(icon, null);
        };
        Update();
        icon.Visible = true;
        timer.Tick += (o, e) =>
        {
            if (close.WaitOne(0)) Close();  // the setup is about to replace or remove this file
            else if (opened.WaitOne(0)) Open();
            else Update();
        };
        timer.Start();
        if (!login) Open();
    }

    // Opened from the Start menu or by the setup.
    async void Open()
    {
        if (State() == ServiceControllerStatus.Stopped && !WindowOpen && !await Turn(true)) return;
        Say("It is on. Click this icon to turn it off. " + Restart);
    }

    // Windows forgets the provider's wrong addresses when the service starts, but browsers have their
    // own memory and keep them for some minutes.
    const string Restart = "If a site still doesn't open, restart your browser.";

    void Say(string text) { icon.ShowBalloonTip(5000, Title, text, ToolTipIcon.None); }

    async void Exit()
    {
        if (await Turn(false)) Close();
    }

    void Close()
    {
        timer.Stop();
        icon.Visible = false;
        ExitThread();
    }

    // null: the service is not installed.
    ServiceControllerStatus? State()
    {
        try { service.Refresh(); return service.Status; }
        catch (InvalidOperationException) { return null; }
    }

    void Update()
    {
        ServiceControllerStatus? state = State();
        if (state == null && busy == null) { Close(); return; }
        bool running = state == ServiceControllerStatus.Running, paused = !running && WindowOpen;
        string text = busy ?? (running ? "On" : paused ? "Paused by the open window" : state == ServiceControllerStatus.Stopped ? "Off" : "Please wait...");
        status.Text = Title + ": " + text;
        icon.Text = status.Text;
        icon.Icon = running ? on : off;
        turn.Text = running ? "Turn off" : "Turn on";
        turn.Enabled = busy == null && !paused && (running || state == ServiceControllerStatus.Stopped);
        exit.Text = running ? "Turn off and exit" : "Exit";
        exit.Enabled = busy == null;
    }

    async Task<bool> Turn(bool start)
    {
        if (busy != null) return false;
        busy = start ? "Turning on..." : "Turning off...";
        Update();
        string error = await Task.Run(() => Change(start));
        busy = null;
        Update();
        if (error != null) icon.ShowBalloonTip(5000, Title, error, ToolTipIcon.Warning);
        return error == null;
    }

    // Returns the error, or null if it worked.
    static string Change(bool start)
    {
        try
        {
            using (var s = new ServiceController(Service))
            {
                if (start && s.Status == ServiceControllerStatus.Stopped) s.Start();
                if (!start && s.Status == ServiceControllerStatus.Running) s.Stop();
                s.WaitForStatus(start ? ServiceControllerStatus.Running : ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                return null;
            }
        }
        catch (InvalidOperationException e) { return "Could not turn it " + (start ? "on: " : "off: ") + (e.InnerException ?? e).Message; }
        catch (System.ServiceProcess.TimeoutException) { return "It did not turn " + (start ? "on" : "off") + " in time. Try again."; }
    }

    // The window and "Report a problem" stop the service while they work and start it again afterwards.
    static bool WindowOpen
    {
        get
        {
            Mutex m;
            try
            {
                if (!Mutex.TryOpenExisting(@"Global\TenkisUnblockWindow", MutexRights.Synchronize, out m)) return false;
                m.Dispose();
                return true;
            }
            catch (UnauthorizedAccessException) { return true; }  // it is open as administrator
        }
    }

    static bool StartsWithWindows
    {
        get { return 2.Equals(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\" + Service, "Start", null)); }
    }

    // Windows asks for permission, because this changes the service.
    static void SetAutostart(bool start)
    {
        RunAsAdministrator(Path.Combine(Environment.SystemDirectory, "sc.exe"), "config " + Service + " start= " + (start ? "auto" : "demand"), ProcessWindowStyle.Hidden);
    }

    static void Report()
    {
        RunAsAdministrator(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Service + ".exe"), "feedback", ProcessWindowStyle.Normal);
    }

    static void RunAsAdministrator(string program, string arguments, ProcessWindowStyle window)
    {
        Task.Run(() =>
        {
            try { using (Process.Start(new ProcessStartInfo(program, arguments) { Verb = "runas", WindowStyle = window })) { } }
            catch (Win32Exception) { }  // the user said no
        });
    }

    static Icon Gray(Icon color)
    {
        using (Bitmap from = color.ToBitmap())
        using (var to = new Bitmap(from.Width, from.Height))
        using (var gray = new ImageAttributes())
        {
            gray.SetColorMatrix(new ColorMatrix(new[]
            {
                new[] { .3f, .3f, .3f, 0, 0 }, new[] { .59f, .59f, .59f, 0, 0 }, new[] { .11f, .11f, .11f, 0, 0 },
                new[] { 0f, 0, 0, 1, 0 }, new[] { 0f, 0, 0, 0, 1 },
            }));
            using (Graphics g = Graphics.FromImage(to))
                g.DrawImage(from, new Rectangle(0, 0, to.Width, to.Height), 0, 0, from.Width, from.Height, GraphicsUnit.Pixel, gray);
            IntPtr handle = to.GetHicon();
            try { return (Icon)Icon.FromHandle(handle).Clone(); }
            finally { DestroyIcon(handle); }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { timer.Dispose(); icon.Dispose(); service.Dispose(); }
        base.Dispose(disposing);
    }
}
