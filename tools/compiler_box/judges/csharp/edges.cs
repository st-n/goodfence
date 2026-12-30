// Prints, as one JSON object per line, which files of the corpus each C# file uses, as Roslyn binds the names.
// Arguments: folders or files below /work, and -d:SYMBOL. Generators, analyzers and MSBuild are never loaded.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

static class Edges
{
    static readonly string Runtime = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
    static readonly HashSet<string> Unbound = ["CS0103", "CS0234", "CS0246", "CS0400", "CS0426"];

    static int Main(string[] args)
    {
        string roslyn = Path.Combine(Directory.GetDirectories("/tools/dotnet/sdk").Single(), "Roslyn", "bincore");
        AssemblyLoadContext.Default.Resolving += (context, name) =>
            context.LoadFromAssemblyPath(Path.Combine(roslyn, name.Name + ".dll"));
        return Print(args);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Print(string[] args)
    {
        var symbols = args.Where(a => a.StartsWith("-d:")).Select(a => a[3..]);
        var options = new CSharpParseOptions(LanguageVersion.Preview, preprocessorSymbols: symbols);
        var trees = args.Where(a => !a.StartsWith("-d:")).SelectMany(Sources).Distinct().Order(StringComparer.Ordinal)
            .Select(p => CSharpSyntaxTree.ParseText(File.ReadAllText(p), options, p)).ToList();
        if (trees.Count == 0) throw new ArgumentException("no C# file");
        var platform = Directory.GetFiles(Runtime, "*.dll").Where(IsManaged).Select(p => MetadataReference.CreateFromFile(p));
        var compilation = CSharpCompilation.Create("corpus", trees, platform,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
        foreach (var tree in trees)
        {
            var model = compilation.GetSemanticModel(tree);
            var seen = new HashSet<string>();
            foreach (var name in tree.GetRoot().DescendantNodes().OfType<SimpleNameSyntax>())
            {
                var info = model.GetSymbolInfo(name);
                foreach (var symbol in info.Symbol is null ? info.CandidateSymbols : [info.Symbol])
                {
                    if (symbol is ILocalSymbol or IParameterSymbol or ITypeParameterSymbol or IRangeVariableSymbol) continue;
                    var to = symbol.OriginalDefinition.DeclaringSyntaxReferences.Select(r => Shown(r.SyntaxTree.FilePath))
                        .Where(p => p != Shown(tree.FilePath)).Distinct().Order(StringComparer.Ordinal).ToArray();
                    var full = symbol.OriginalDefinition.ToDisplayString();
                    if (to.Length > 0 && seen.Add($"{Line(name)} {full}"))
                        Emit(new { from = Shown(tree.FilePath), line = Line(name), kind = symbol.Kind.ToString(), symbol = full, certain = info.Symbol != null, to });
                }
            }
            foreach (var d in model.GetDiagnostics().Where(d => Unbound.Contains(d.Id)))
                Emit(new { from = Shown(tree.FilePath), line = d.Location.GetLineSpan().StartLinePosition.Line + 1, unresolved = d.GetMessage() });
        }
        return 0;
    }

    static IEnumerable<string> Sources(string path) =>
        File.Exists(path) ? [Path.GetFullPath(path)] : Directory.GetFiles(Path.GetFullPath(path), "*.cs", SearchOption.AllDirectories);

    static bool IsManaged(string path)
    {
        try { System.Reflection.AssemblyName.GetAssemblyName(path); return true; }
        catch (BadImageFormatException) { return false; }
    }

    static string Shown(string path) => Path.GetRelativePath("/work", path);
    static int Line(SyntaxNode node) => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
    static void Emit(object edge) => Console.WriteLine(JsonSerializer.Serialize(edge));
}
