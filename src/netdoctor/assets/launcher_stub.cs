using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("Tako")]
[assembly: AssemblyDescription("Tako — обход блокировок и маршрутизация")]
[assembly: AssemblyProduct("Tako")]
[assembly: AssemblyVersion("0.7.11.0")]
[assembly: AssemblyFileVersion("0.7.11.0")]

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

    [STAThread]
    private static int Main(string[] args)
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string pythonw = Path.Combine(baseDir, ".venv", "Scripts", "pythonw.exe");
        string python = Path.Combine(baseDir, ".venv", "Scripts", "python.exe");
        string exe = File.Exists(pythonw) ? pythonw : (File.Exists(python) ? python : null);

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

        var argBuilder = new StringBuilder("-m netdoctor.ui_v2.launcher");
        foreach (string a in args)
        {
            argBuilder.Append(' ');
            argBuilder.Append(QuoteArg(a));
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            Arguments = argBuilder.ToString(),
            WorkingDirectory = baseDir,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        try
        {
            Process.Start(psi);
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
}
