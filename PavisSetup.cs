using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

internal static class PavisSetup
{
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            bool stage = args.Length == 2 && args[0] == "--stage";
            if (!stage && args.Length != 0)
                return 2;

            string target = stage ? Path.GetFullPath(args[1]) : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "PAVIS");
            if (!stage && MessageBox.Show("Install PAVIS for this Windows account?\n\n" + target,
                "PAVIS Setup", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
                return 0;

            InstallFiles(target);
            if (!stage)
            {
                CreateShortcut(Environment.SpecialFolder.DesktopDirectory, target);
                CreateShortcut(Environment.SpecialFolder.Programs, target);
                MessageBox.Show("PAVIS is installed. Open it from Start or the desktop.", "PAVIS Setup",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return 0;
        }
        catch (Exception error)
        {
            if (args.Length == 0)
                MessageBox.Show(error.Message, "PAVIS Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static void InstallFiles(string target)
    {
        Directory.CreateDirectory(target);
        using (Stream payload = Assembly.GetExecutingAssembly().GetManifestResourceStream("PAVIS.Payload"))
        using (var archive = new ZipArchive(payload, ZipArchiveMode.Read))
        {
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (entry.Name != entry.FullName || entry.Name.Length == 0 || entry.Name == "." || entry.Name == "..")
                    throw new InvalidDataException("Unexpected path in the PAVIS installer.");
                entry.ExtractToFile(Path.Combine(target, entry.Name), true);
            }
        }
    }

    private static void CreateShortcut(Environment.SpecialFolder location, string target)
    {
        string path = Environment.GetFolderPath(location);
        string exe = Path.Combine(target, "PAVIS.exe");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(Path.Combine(path, "PAVIS.lnk"));
        link.TargetPath = exe;
        link.WorkingDirectory = target;
        link.IconLocation = exe + ",0";
        link.Description = "PAVIS Windows Health";
        link.Save();
    }
}
