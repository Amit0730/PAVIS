using System;
using System.Diagnostics;
using System.IO;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

internal static class PavisLauncher
{
    [STAThread]
    private static int Main(string[] args)
    {
        bool login = args.Length == 1 && args[0] == "--login";
        string folder = AppDomain.CurrentDomain.BaseDirectory;
        try
        {
            string script = Path.Combine(folder, "pavis_desktop.py");
            if (!File.Exists(script))
                throw new FileNotFoundException("Keep PAVIS.exe alongside pavis_desktop.py.", script);

            string python = FindPython(folder);
            if (python == null)
                throw new InvalidOperationException("PAVIS requires Python 3.12 or newer with Tcl/Tk.");

            if (args.Length != 0 && !login)
                throw new ArgumentException("The only supported option is --login.");

            var start = new ProcessStartInfo(python, "\"" + script + "\"" + (login ? " --login-dashboard" : ""));
            start.WorkingDirectory = folder;
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            using (var process = Process.Start(start))
            {
                if (process == null)
                    throw new InvalidOperationException("Windows could not start PAVIS.");
                RunTray(process, folder);
                if (process.HasExited && process.ExitCode != 0)
                    throw new InvalidOperationException("The PAVIS dashboard exited unexpectedly.");
            }
            return 0;
        }
        catch (Exception error)
        {
            if (login)
            {
                ShowLoginNotice(folder, "Sign-in scan could not start", error.Message, ToolTipIcon.Warning);
                return 1;
            }
            MessageBox.Show(error.Message, "PAVIS", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static void ShowLoginNotice(string folder, string title, string message, ToolTipIcon severity)
    {
        try
        {
            using (Icon icon = LoadIcon(folder))
            using (var tray = new NotifyIcon())
            using (var timer = new Timer())
            using (var context = new ApplicationContext())
            {
                tray.Icon = icon;
                tray.Text = "PAVIS Windows Health";
                tray.BalloonTipClosed += (sender, args) => context.ExitThread();
                tray.BalloonTipClicked += (sender, args) => context.ExitThread();
                timer.Interval = 12000;
                timer.Tick += (sender, args) => context.ExitThread();
                tray.Visible = true;
                timer.Start();
                tray.ShowBalloonTip(10000, title, message, severity);
                Application.Run(context);
            }
        }
        catch (Exception error)
        {
            // Windows may have no notification area in a non-interactive session.
            Trace.TraceWarning("Could not show the PAVIS sign-in notification: {0}", error.Message);
        }
    }

    private static Icon LoadIcon(string folder)
    {
        string path = Path.Combine(folder, "pavis.ico");
        return File.Exists(path) ? new Icon(path, SystemInformation.SmallIconSize) : (Icon)SystemIcons.Application.Clone();
    }

    [DllImport("user32.dll")]
    private static extern bool ShowWindowAsync(IntPtr window, int command);
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr window);

    private static void OpenDashboard(Process process)
    {
        process.Refresh();
        IntPtr window = process.MainWindowHandle;
        if (window != IntPtr.Zero)
        {
            ShowWindowAsync(window, 9);
            SetForegroundWindow(window);
        }
    }

    private static void RunTray(Process process, string folder)
    {
        using (Icon icon = LoadIcon(folder))
        using (var menu = new ContextMenuStrip())
        using (var tray = new NotifyIcon())
        using (var context = new ApplicationContext())
        {
            menu.Items.Add("Open PAVIS", null, (sender, args) => OpenDashboard(process));
            menu.Items.Add("Close PAVIS", null, (sender, args) => process.CloseMainWindow());
            tray.Icon = icon;
            tray.Text = "PAVIS Windows Health";
            tray.ContextMenuStrip = menu;
            tray.DoubleClick += (sender, args) => OpenDashboard(process);

            // A process exit wakes the message loop. There is no polling or background scanning here.
            using (var dispatcher = new Control())
            {
                IntPtr handle = dispatcher.Handle;
                EventHandler exited = (sender, args) => dispatcher.BeginInvoke((Action)context.ExitThread);
                process.Exited += exited;
                try
                {
                    process.EnableRaisingEvents = true;
                    if (!process.HasExited)
                    {
                        tray.Visible = true;
                        Application.Run(context);
                    }
                }
                finally
                {
                    process.Exited -= exited;
                    tray.Visible = false;
                }
            }
        }
    }

    private static string FindPython(string folder)
    {
        string bundled = Path.Combine(folder, "runtime", "pythonw.exe");
        if (File.Exists(bundled))
            return bundled;
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string[] roots = {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\Python"),
            Path.Combine(profile, @"AppData\Local\Programs\Python"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
        };
        foreach (string root in roots)
        {
            string selected = FindInstalledPython(root);
            if (selected != null)
                return selected;
        }
        return null;
    }

    private static string FindInstalledPython(string root)
    {
        if (!Directory.Exists(root))
            return null;

        string selected = null;
        int bestMinor = 11;
        try
        {
            foreach (string directory in Directory.EnumerateDirectories(root, "Python3*"))
            {
                string name = Path.GetFileName(directory);
                int minor;
                if (name.Length <= 7 || !Int32.TryParse(name.Substring(7), out minor) || minor <= bestMinor)
                    continue;
                string candidate = Path.Combine(directory, "pythonw.exe");
                if (File.Exists(candidate) && File.Exists(Path.Combine(directory, "Lib", "tkinter", "__init__.py")))
                {
                    selected = candidate;
                    bestMinor = minor;
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            // A protected installation directory must not stop discovery in other locations.
        }
        catch (IOException)
        {
            // Continue if a directory becomes unavailable during enumeration.
        }
        return selected;
    }
}
