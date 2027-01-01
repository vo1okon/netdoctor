using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("Tako")]
[assembly: AssemblyDescription("Tako — обход блокировок и маршрутизация")]
[assembly: AssemblyProduct("Tako")]
[assembly: AssemblyVersion("0.7.13.0")]
[assembly: AssemblyFileVersion("0.7.13.0")]

internal static class TakoLauncher
{
    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg))
            return "\"\"";
        if (arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0)
            return arg;
        var sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0)
            sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    private static string FindPythonExe(string baseDir)
    {
        string pythonw = Path.Combine(baseDir, ".venv", "Scripts", "pythonw.exe");
        if (File.Exists(pythonw))
            return pythonw;
        string python = Path.Combine(baseDir, ".venv", "Scripts", "python.exe");
        if (File.Exists(python))
            return python;
        return null;
    }

    private static bool IsVenvHealthy(string baseDir)
    {
        if (FindPythonExe(baseDir) == null)
            return false;
        string cfgPath = Path.Combine(baseDir, ".venv", "pyvenv.cfg");
        if (!File.Exists(cfgPath))
            return false;
        try
        {
            string[] lines = File.ReadAllLines(cfgPath);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                int eq = line.IndexOf('=');
                if (eq <= 0)
                    continue;
                string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                if (key == "home")
                {
                    string homeDir = line.Substring(eq + 1).Trim();
                    return !string.IsNullOrEmpty(homeDir) && Directory.Exists(homeDir);
                }
            }
        }
        catch
        {
            return false;
        }
        return false;
    }

    private static bool RunRepairInstall(string baseDir)
    {
        string installBat = Path.Combine(baseDir, "install.bat");
        if (!File.Exists(installBat))
            return false;
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = "/c \"\"" + installBat + "\" --no-pause\"",
            WorkingDirectory = baseDir,
            UseShellExecute = false,
            CreateNoWindow = false,
        };
        try
        {
            Process proc = Process.Start(psi);
            if (proc == null)
                return false;
            proc.WaitForExit();
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static Process StartApp(string baseDir, string exe, string[] args)
    {
        var argBuilder = new StringBuilder("-m netdoctor.ui_v2.launcher");
        for (int i = 0; i < args.Length; i++)
        {
            argBuilder.Append(' ');
            argBuilder.Append(QuoteArg(args[i]));
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            Arguments = argBuilder.ToString(),
            WorkingDirectory = baseDir,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        string srcDir = Path.Combine(baseDir, "src");
        string existingPyPath = Environment.GetEnvironmentVariable("PYTHONPATH");
        psi.EnvironmentVariables["PYTHONUTF8"] = "1";
        psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8";
        psi.EnvironmentVariables["PYTHONPATH"] = string.IsNullOrEmpty(existingPyPath)
            ? srcDir
            : (srcDir + ";" + existingPyPath);

        return Process.Start(psi);
    }

    [STAThread]
    private static int Main(string[] args)
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        bool repaired = false;

        if (!IsVenvHealthy(baseDir))
        {
            repaired = RunRepairInstall(baseDir);
            if (!IsVenvHealthy(baseDir))
            {
                MessageBox.Show(
                    "Окружение Python (.venv) не найдено или повреждено после переноса. Запустите install.bat или run.bat из папки Tako.",
                    "Tako",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }
        }

        for (int attempt = 0; attempt < 2; attempt++)
        {
            string exe = FindPythonExe(baseDir);
            if (exe == null)
            {
                MessageBox.Show(
                    "Окружение Python (.venv) не найдено. Запустите install.bat из папки Tako.",
                    "Tako",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }

            try
            {
                Process proc = StartApp(baseDir, exe, args);
                if (proc == null)
                {
                    MessageBox.Show(
                        "Не удалось запустить процесс Tako.",
                        "Tako",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error
                    );
                    return 1;
                }
                if (proc.WaitForExit(1500) && proc.ExitCode != 0)
                {
                    if (!repaired && attempt == 0 && File.Exists(Path.Combine(baseDir, "install.bat")))
                    {
                        repaired = true;
                        RunRepairInstall(baseDir);
                        if (IsVenvHealthy(baseDir))
                            continue;
                    }
                    MessageBox.Show(
                        "Tako завершился сразу после запуска (код " + proc.ExitCode + "). Попробуйте запустить run.bat или install.bat.",
                        "Tako",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error
                    );
                    return proc.ExitCode;
                }
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Не удалось запустить Tako: " + ex.Message,
                    "Tako",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }
        }
        return 1;
    }
}
