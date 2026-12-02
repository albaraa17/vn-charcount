using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using GameRes;

namespace GarbroCli
{
    internal static class Program
    {
        private static readonly HashSet<string> ScriptExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".ks", ".tjs", ".scn", ".ss", ".ast", ".lua", ".txt", ".csv", ".tsv",
            ".json", ".ybn", ".ws2", ".wsc", ".cst", ".mjo", ".s", ".kgo", ".rpy", ".lsc"
        };

        private const long MaxScriptBytes = 16L * 1024 * 1024;

        private static int Main(string[] args)
        {
            if (args.Length >= 2 && string.Equals(args[0], "batch", StringComparison.OrdinalIgnoreCase))
            {
                string manifestPath = Path.GetFullPath(args[1]);
                if (!File.Exists(manifestPath))
                {
                    Console.Error.WriteLine("Batch manifest not found: " + manifestPath);
                    return 2;
                }
                string garbroDir = ResolveGarbroDir();
                if (garbroDir == null)
                    return 1;
                RegisterAssemblyResolver(garbroDir);
                return RunBatch(garbroDir, manifestPath);
            }

            if (args.Length < 4 || args[0] != "x" || args[1] != "-o")
            {
                Console.Error.WriteLine("Usage: GarbroCli.exe x -o <output_dir> <archive_path>");
                Console.Error.WriteLine("       GarbroCli.exe batch <manifest_path>");
                return 2;
            }

            string outDir = Path.GetFullPath(args[2]);
            string archivePath = Path.GetFullPath(args[3]);
            if (!File.Exists(archivePath))
            {
                Console.Error.WriteLine("Archive not found: " + archivePath);
                return 1;
            }

            string singleGarbroDir = ResolveGarbroDir();
            if (singleGarbroDir == null)
                return 1;
            RegisterAssemblyResolver(singleGarbroDir);

            FormatCatalog catalog = InitializeCatalog(singleGarbroDir);
            int extracted = ExtractArchive(catalog, outDir, archivePath);
            return extracted > 0 ? 0 : 1;
        }

        private static string ResolveGarbroDir()
        {
            string garbroDir = Environment.GetEnvironmentVariable("VNCC_GARBRO_DIR");
            if (string.IsNullOrWhiteSpace(garbroDir))
            {
                garbroDir = AppDomain.CurrentDomain.BaseDirectory;
            }
            garbroDir = Path.GetFullPath(garbroDir);

            string gameResPath = Path.Combine(garbroDir, "GameRes.dll");
            if (!File.Exists(gameResPath))
            {
                Console.Error.WriteLine(
                    "GameRes.dll not found in " + garbroDir + ". Set VNCC_GARBRO_DIR to your GARbro folder.");
                return null;
            }
            return garbroDir;
        }

        private static void RegisterAssemblyResolver(string garbroDir)
        {
            AppDomain.CurrentDomain.AssemblyResolve += delegate(object sender, ResolveEventArgs eventArgs)
            {
                string simpleName = new AssemblyName(eventArgs.Name).Name + ".dll";
                string candidate = Path.Combine(garbroDir, simpleName);
                return File.Exists(candidate) ? Assembly.LoadFrom(candidate) : null;
            };
        }

        private static FormatCatalog InitializeCatalog(string garbroDir)
        {
            FormatCatalog catalog = FormatCatalog.Instance;
            string formatsDat = Path.Combine(garbroDir, "GameData", "Formats.dat");
            if (File.Exists(formatsDat))
            {
                using (FileStream fs = File.OpenRead(formatsDat))
                {
                    catalog.DeserializeScheme(fs);
                }
            }

            catalog.ParametersRequest += delegate(object sender, ParametersRequestEventArgs e)
            {
                // Unknown XP3 encryption triggers a scheme picker and yields garbled dummy names if accepted.
                // Known Kirikiri games resolve directly from Formats.dat without prompting.
                if (sender != null && string.Equals(sender.GetType().Name, "Xp3Opener", StringComparison.Ordinal))
                {
                    e.InputResult = false;
                }
                else
                {
                    e.InputResult = true;
                }
            };
            return catalog;
        }

        private static int RunBatch(string garbroDir, string manifestPath)
        {
            FormatCatalog catalog = InitializeCatalog(garbroDir);
            string[] lines = File.ReadAllLines(manifestPath, Encoding.UTF8);
            int totalExtracted = 0;

            foreach (string rawLine in lines)
            {
                if (string.IsNullOrWhiteSpace(rawLine))
                    continue;
                int sep = rawLine.IndexOf('\t');
                if (sep <= 0 || sep + 1 >= rawLine.Length)
                    continue;

                string archivePath = Path.GetFullPath(rawLine.Substring(0, sep).Trim());
                string outDir = Path.GetFullPath(rawLine.Substring(sep + 1).Trim());
                if (!File.Exists(archivePath))
                {
                    Console.Error.WriteLine("Archive not found: " + archivePath);
                    continue;
                }

                try
                {
                    int n = ExtractArchive(catalog, outDir, archivePath);
                    if (n > 0)
                        totalExtracted += n;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Batch entry failed for " + archivePath + ": " + ex.Message);
                }
            }

            Console.WriteLine("Batch total extracted: " + totalExtracted + " script files");
            return totalExtracted > 0 ? 0 : 1;
        }

        private static int ExtractArchive(FormatCatalog catalog, string outDir, string archivePath)
        {
            ArcFile arc = null;
            try
            {
                arc = ArcFile.TryOpen(archivePath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Failed to open archive " + archivePath + ": " + ex.Message);
                return 0;
            }

            if (arc == null)
            {
                string detail = catalog.LastError != null ? catalog.LastError.Message : "unknown format or key required";
                Console.Error.WriteLine("GARbro could not open archive " + archivePath + ": " + detail);
                return 0;
            }

            string outPrefix = outDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            int count = 0;

            using (arc)
            {
                foreach (Entry entry in arc.Dir)
                {
                    if (entry == null || string.IsNullOrWhiteSpace(entry.Name))
                        continue;

                    string ext = Path.GetExtension(entry.Name);
                    if (string.IsNullOrEmpty(ext) || !ScriptExts.Contains(ext))
                        continue;

                    if (entry.Size > MaxScriptBytes)
                        continue;

                    string safeRel = SanitizeRelativePath(entry.Name);
                    if (string.IsNullOrEmpty(safeRel))
                        continue;

                    string dst = Path.GetFullPath(Path.Combine(outDir, safeRel));
                    if (!dst.StartsWith(outPrefix, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (dst.Length >= 248)
                        continue;

                    try
                    {
                        using (Stream srcStream = arc.OpenEntry(entry))
                        {
                            if (srcStream == null)
                                continue;
                            Directory.CreateDirectory(outDir);
                            string parent = Path.GetDirectoryName(dst);
                            if (!string.IsNullOrEmpty(parent))
                                Directory.CreateDirectory(parent);
                            using (FileStream outFs = File.Create(dst))
                            {
                                srcStream.CopyTo(outFs);
                            }
                            count++;
                        }
                    }
                    catch
                    {
                        // Skip individual protected/unreadable entries without aborting the archive.
                    }
                }
            }

            if (count > 0)
                Console.WriteLine("Extracted " + count + " script files to " + outDir);
            return count;
        }

        private static string SanitizeRelativePath(string rawName)
        {
            char[] invalidFileChars = Path.GetInvalidFileNameChars();
            string[] rawParts = rawName.Replace('/', '\\').Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            var cleanParts = new List<string>(rawParts.Length);

            foreach (string part in rawParts)
            {
                if (part == "." || part == "..")
                    continue;

                string cleaned = part;
                for (int i = 0; i < invalidFileChars.Length; i++)
                {
                    cleaned = cleaned.Replace(invalidFileChars[i], '_');
                }
                cleaned = cleaned.TrimEnd('.', ' ');
                if (!string.IsNullOrEmpty(cleaned))
                    cleanParts.Add(cleaned);
            }

            return cleanParts.Count > 0 ? string.Join(Path.DirectorySeparatorChar.ToString(), cleanParts.ToArray()) : string.Empty;
        }
    }
}
