using System;
using System.Collections;
using System.IO;
using System.Reflection;

// Minimal CLI shim around GARbro's GameRes.dll:
// Usage: GarbroCli x -o <output_dir> <archive_path>
if (args.Length < 4 || args[0] != "x" || args[1] != "-o")
{
    Console.Error.WriteLine("Usage: GarbroCli x -o <output_dir> <archive_path>");
    return 2;
}

string outDir = Path.GetFullPath(args[2]);
string archivePath = Path.GetFullPath(args[3]);
if (!File.Exists(archivePath))
{
    Console.Error.WriteLine($"Archive not found: {archivePath}");
    return 1;
}

string? garbroDir = Environment.GetEnvironmentVariable("VNCC_GARBRO_DIR");
if (string.IsNullOrWhiteSpace(garbroDir))
{
    garbroDir = AppContext.BaseDirectory;
}

string gameResPath = Path.Combine(garbroDir, "GameRes.dll");
if (!File.Exists(gameResPath))
{
    Console.Error.WriteLine(
        $"GameRes.dll not found in {garbroDir}. Set VNCC_GARBRO_DIR to your GARbro installation folder.");
    return 1;
}

Assembly gameRes = Assembly.LoadFrom(gameResPath);
Type? catalogType = gameRes.GetType("GameRes.FormatCatalog");
if (catalogType is null)
{
    Console.Error.WriteLine("Could not locate GameRes.FormatCatalog in GameRes.dll");
    return 1;
}

object? catalog = catalogType.GetProperty("Instance", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
if (catalog is null)
{
    Console.Error.WriteLine("FormatCatalog.Instance returned null");
    return 1;
}

// Deserialize scheme/encryption key database if GameData/Formats.dat exists alongside GARbro
MethodInfo? deserializeScheme = catalogType.GetMethod("DeserializeScheme");
string formatsDat = Path.Combine(garbroDir, "GameData", "Formats.dat");
if (deserializeScheme is not null && File.Exists(formatsDat))
{
    using FileStream fs = File.OpenRead(formatsDat);
    deserializeScheme.Invoke(catalog, new object[] { fs });
}

MethodInfo? openArc = catalogType.GetMethod("OpenArc", new[] { typeof(string) });
if (openArc is null)
{
    Console.Error.WriteLine("FormatCatalog.OpenArc(string) not found");
    return 1;
}

using var arc = openArc.Invoke(catalog, new object[] { archivePath }) as IDisposable;
if (arc is null)
{
    Console.Error.WriteLine($"GARbro could not open archive: {archivePath}");
    return 1;
}

Type arcType = arc.GetType();
var dirObj = arcType.GetProperty("Dir")?.GetValue(arc) as IEnumerable;
MethodInfo? openEntry = arcType.GetMethod("OpenEntry");
if (dirObj is null || openEntry is null)
{
    Console.Error.WriteLine("Archive object does not expose Dir / OpenEntry");
    return 1;
}

string[] scriptExts = { ".ks", ".tjs", ".scn", ".ss", ".ast", ".lua", ".txt", ".csv", ".tsv", ".json", ".ybn", ".ws2", ".wsc", ".cst", ".mjo", ".s", ".kgo", ".rpy" };
Directory.CreateDirectory(outDir);
int count = 0;

foreach (object entry in dirObj)
{
    string? name = entry.GetType().GetProperty("Name")?.GetValue(entry) as string;
    if (string.IsNullOrWhiteSpace(name)) continue;

    string lower = name.ToLowerInvariant();
    bool isScript = Array.Exists(scriptExts, ext => lower.EndsWith(ext));
    if (!isScript && !string.IsNullOrEmpty(Path.GetExtension(lower))) continue;

    string safeRel = name.Replace('/', Path.DirectorySeparatorChar).TrimStart(Path.DirectorySeparatorChar);
    string dst = Path.GetFullPath(Path.Combine(outDir, safeRel));
    if (!dst.StartsWith(outDir, StringComparison.OrdinalIgnoreCase)) continue;

    Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
    using var stream = openEntry.Invoke(arc, new[] { entry }) as Stream;
    if (stream is null) continue;
    using FileStream outFs = File.Create(dst);
    stream.CopyTo(outFs);
    count++;
}

Console.WriteLine($"Extracted {count} script/extensionless entries to {outDir}");
return count > 0 ? 0 : 1;
