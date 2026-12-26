// The setup program: one file that installs or removes Tenki's Unblock. The files to install are
// inside it (see build.ps1).
//
// Usage (administrator):
//   TenkisUnblock-Setup.exe                      ask how to use it, then install
//   TenkisUnblock-Setup.exe /always [/quiet]     install, start with Windows
//   TenkisUnblock-Setup.exe /window [/quiet]     install, work only while the window is open
//   Uninstall.exe /uninstall [/quiet]            remove (Windows runs this from "Installed apps")
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32;

public static class Setup
{
    const string Name = "TenkisUnblock", Title = "Tenki's Unblock", Version = "1.1";
    const string TrayName = Name + "Tray", StartupKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + Name;
    static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Name);
    static readonly string Program = Path.Combine(Folder, Name + ".exe");
    static readonly string TrayProgram = Path.Combine(Folder, TrayName + ".exe");  // the icon next to the clock
    static readonly string Uninstaller = Path.Combine(Folder, "Uninstall.exe");
    static readonly string Menu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), Title);
    static readonly string[] Files = { Name + ".exe", "WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt" };
    // Written by the program while it runs.
    static readonly string[] Data = { "networks.txt", "sites.txt", "failed-sites.txt", "report.txt", "feedback.txt", "method.txt" };
    // The names of our shortcuts; version 1.0 had "Send feedback".
    const string Report = "Report a problem", OldReport = "Send feedback";
    static bool quiet;

    public static int Main(string[] args)
    {
        quiet = args.Contains("/quiet");
        bool remove = args.Contains("/uninstall");
        Console.Title = Title + (remove ? " - uninstall" : " - setup");
        Console.WriteLine("\n   {0} {1}  -  {2}\n", Title, Version, remove ? "uninstall" : "setup");
        int code = 0;
        try
        {
            if (remove)
            {
                if (!quiet && !Yes("Remove " + Title + " from this computer? (y/n) ")) return 0;
                Remove();
            }
            else Install(args.Contains("/always") ? true : args.Contains("/window") ? false : AskAlways());
        }
        catch (Exception e)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("   ERROR: " + e.Message);
            Console.ResetColor();
            code = 1;
        }
        if (!quiet)
        {
            Console.WriteLine("\n   Press any key to close.");
            Console.ReadKey(true);
        }
        return code;
    }

    static bool AskAlways()
    {
        Console.WriteLine("   It opens websites your internet provider blocks. It is not a VPN and does not");
        Console.WriteLine("   change your Windows settings. You can remove it in Settings > Apps.\n");
        Console.WriteLine("   How do you want to use it?\n");
        Console.WriteLine("     1  Always on: starts with Windows, turn it off with the icon next to the clock");
        Console.WriteLine("     2  Only when I open it: works while its window is open\n");
        Console.Write("   Press 1 or 2: ");
        for (; ; )
        {
            char c = Console.ReadKey(true).KeyChar;
            if (c != '1' && c != '2') continue;
            Console.WriteLine(c + "\n");
            return c == '1';
        }
    }

    static bool Yes(string question)
    {
        Console.Write("   " + question);
        bool yes = char.ToLowerInvariant(Console.ReadKey(true).KeyChar) == 'y';
        Console.WriteLine(yes ? "y\n" : "n\n");
        return yes;
    }

    static void Install(bool always)
    {
        if (RuntimeArchitecture() != "AMD64") throw new Exception("This program needs 64-bit Windows on an Intel or AMD processor.");
        CloseWindow();
        RemoveTray();
        RemoveService();
        Console.WriteLine("   Copying files to " + Folder);
        Directory.CreateDirectory(Folder);
        foreach (string f in Files) Extract(f);
        if (always) Extract(TrayName + ".exe");
        File.Copy(Assembly.GetExecutingAssembly().Location, Uninstaller, true);

        Directory.CreateDirectory(Menu);
        Shortcut(Title, always ? TrayProgram : Program, "", "Opens blocked websites");
        Shortcut(Report, Program, "feedback", "Tests your connection and prepares a report");
        File.Delete(Path.Combine(Menu, OldReport + ".lnk"));
        using (RegistryKey k = Registry.LocalMachine.CreateSubKey(UninstallKey))
        {
            k.SetValue("DisplayName", Title);
            k.SetValue("DisplayVersion", Version);
            k.SetValue("DisplayIcon", Program);
            k.SetValue("Publisher", "Tenki");
            k.SetValue("InstallLocation", Folder);
            k.SetValue("UninstallString", "\"" + Uninstaller + "\" /uninstall");
            k.SetValue("QuietUninstallString", "\"" + Uninstaller + "\" /uninstall /quiet");
            k.SetValue("EstimatedSize", (int)(new DirectoryInfo(Folder).GetFiles().Sum(f => f.Length) / 1024), RegistryValueKind.DWord);
            k.SetValue("NoModify", 1, RegistryValueKind.DWord);
            k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
        if (always)
        {
            Sc("create " + Name + " binPath= \"\\\"" + Program + "\\\"\" start= auto depend= BFE DisplayName= \"" + Title + "\"");
            Sc("description " + Name + " \"Opens blocked websites (handles DNS queries and the first packet of each connection).\"");
            Sc("failure " + Name + " reset= 86400 actions= restart/5000/restart/15000/restart/60000");
            // The Windows default, plus: people who use this computer (IU) may start (RP) and stop (WP)
            // the service, so the icon works without an administrator prompt. They can't change it.
            Sc("sdset " + Name + " D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)");
            using (var s = new ServiceController(Name))
            {
                s.Start();
                s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
            }
            using (RegistryKey k = Registry.LocalMachine.CreateSubKey(StartupKey)) k.SetValue(Name, "\"" + TrayProgram + "\" /login");
            // Through Explorer, so the icon does not get the administrator rights of the setup.
            Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + TrayProgram + "\"").Dispose();
        }
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("\n   DONE");
        Console.ResetColor();
        Console.WriteLine(always ? "   It is working now and starts with Windows. To turn it off, click its icon next to\n   the clock (it may be behind the ^ arrow)."
            : "   Open \"" + Title + "\" from the Start menu when you need it.");
        Console.WriteLine("   If a site was open or failed before, restart your browser.");
        string other = new[] { "goodbyedpi", "winws", "winws2", "ciadpi" }.FirstOrDefault(n => Process.GetProcessesByName(n).Length > 0);
        if (other != null) Console.WriteLine("   " + other + " is running too. Close it, because the two can get in each other's way.");
    }

    static void Remove()
    {
        CloseWindow();
        RemoveTray();
        RemoveService();
        UnloadDriver();
        foreach (string f in new[] { Title, Report, OldReport }) File.Delete(Path.Combine(Menu, f + ".lnk"));
        if (Directory.Exists(Menu) && !Directory.EnumerateFileSystemEntries(Menu).Any()) Directory.Delete(Menu);
        foreach (string f in Files.Concat(Data))
        {
            string file = Path.Combine(Folder, f);
            try { Retry(() => File.Delete(file)); }
            catch (UnauthorizedAccessException) { Console.WriteLine("   Windows still uses " + f + ". You can delete it after a restart."); }
            catch (IOException) { Console.WriteLine("   Windows still uses " + f + ". You can delete it after a restart."); }
        }
        Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false);
        // This file is in use until it closes, so Windows removes it a moment later. "rmdir" only
        // removes the folder if it is empty.
        Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 3 127.0.0.1 >nul & del \"" + Uninstaller + "\" & rmdir \"" + Folder + "\"")
        { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetTempPath() });
        Console.WriteLine("   REMOVED. Your internet connection is back to how it was.");
    }

    static string RuntimeArchitecture()
    {
        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"))
            return k.GetValue("PROCESSOR_ARCHITECTURE") as string;
    }

    // The window must be closed by the user; the background service has session 0.
    static void CloseWindow()
    {
        for (int i = 0; Process.GetProcessesByName(Name).Any(p => p.SessionId != 0); i++)
        {
            if (quiet) throw new Exception("Close the " + Title + " window first.");
            if (i == 0) Console.WriteLine("   Close the " + Title + " window to continue...");
            Thread.Sleep(500);
        }
    }

    // Closes the icon next to the clock and removes it from startup.
    static void RemoveTray()
    {
        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(StartupKey, true)) if (k != null) k.DeleteValue(Name, false);
        EventWaitHandle close;
        if (EventWaitHandle.TryOpenExisting(TrayName + "Close", out close)) using (close) close.Set();
        for (int i = 0; i < 12 && Process.GetProcessesByName(TrayName).Length > 0; i++) Thread.Sleep(250);
        // Icons of other people who are signed in to this computer.
        foreach (Process p in Process.GetProcessesByName(TrayName))
            using (p) try { p.Kill(); p.WaitForExit(3000); } catch (InvalidOperationException) { }
        if (File.Exists(TrayProgram)) Retry(() => File.Delete(TrayProgram));
    }

    static void RemoveService()
    {
        if (!ServiceController.GetServices().Any(x => x.ServiceName == Name)) return;
        using (var s = new ServiceController(Name))
        {
            if (s.Status != ServiceControllerStatus.Stopped)
            {
                if (s.Status != ServiceControllerStatus.StopPending) s.Stop();
                s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
            }
        }
        Sc("delete " + Name);
        for (int i = 0; i < 40 && ServiceController.GetServices().Any(x => x.ServiceName == Name); i++) Thread.Sleep(250);
        for (int i = 0; i < 40 && Process.GetProcessesByName(Name).Length > 0; i++) Thread.Sleep(250);
    }

    // Only if it is the driver from our folder; other programs may use their own.
    static void UnloadDriver()
    {
        using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDivert"))
        {
            string path = k == null ? null : k.GetValue("ImagePath") as string;
            if (path == null || path.IndexOf(Folder + "\\", StringComparison.OrdinalIgnoreCase) < 0) return;
        }
        Run("sc.exe", "stop WinDivert");
    }

    static void Extract(string name)
    {
        byte[] data;
        using (Stream from = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        using (var copy = new MemoryStream()) { from.CopyTo(copy); data = copy.ToArray(); }
        string file = Path.Combine(Folder, name);
        // Windows locks the driver file while it is loaded; skip it if it is already the same.
        if (File.Exists(file) && File.ReadAllBytes(file).SequenceEqual(data)) return;
        try { Retry(() => File.WriteAllBytes(file, data)); }
        catch (IOException) { UnloadDriver(); Retry(() => File.WriteAllBytes(file, data)); }
    }

    static void Retry(Action a)
    {
        for (int i = 0; ; i++)
        {
            try { a(); return; }
            catch (IOException) { if (i == 7) throw; }
            catch (UnauthorizedAccessException) { if (i == 7) throw; }
            Thread.Sleep(400);
        }
    }

    static void Shortcut(string name, string target, string arguments, string description)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(Path.Combine(Menu, name + ".lnk"));
        link.TargetPath = target;
        link.Arguments = arguments;
        link.WorkingDirectory = Folder;
        link.Description = description;
        link.Save();
    }

    static void Sc(string arguments)
    {
        if (Run("sc.exe", arguments) != 0) throw new Exception("Windows refused to set up the background service (sc " + arguments.Split(' ')[0] + ").");
    }

    static int Run(string program, string arguments)
    {
        using (Process p = Process.Start(new ProcessStartInfo(program, arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }))
        {
            p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return p.ExitCode;
        }
    }
}
