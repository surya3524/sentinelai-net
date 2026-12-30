using IsoCompact;

namespace WireAgent;

/// <summary>Keyword search over a few invented procedures, enough to exercise the workflow.</summary>
public sealed class SamplePolicyLibrary : IPolicyLibrary
{
    private static readonly PolicyExcerpt[] Excerpts =
    [
        new("OPS-12", "Repairing a rejected wire", "Correct formatting and routing number errors only after confirming the value with the originating customer or bank. Never infer a routing number."),
        new("OPS-15", "Address format", "Addresses that mix free text with structured fields are repaired by moving each part into its own field."),
        new("SCR-04", "Clearing a screening alert", "An alert may be cleared as a false positive only when at least two identifiers differ from the listed party. Record which ones."),
        new("SCR-07", "Escalating a screening alert", "Escalate to the sanctions officer when identifiers are missing or match."),
    ];

    public IReadOnlyList<PolicyExcerpt> Search(string query, int max)
    {
        var words = Words(query);
        return Excerpts.Select(e => (Excerpt: e, Score: Words($"{e.Title} {e.Text}").Intersect(words).Count()))
            .Where(x => x.Score > 0).OrderByDescending(x => x.Score).Take(max).Select(x => x.Excerpt).ToList();
    }

    private static HashSet<string> Words(string text) => text.ToLowerInvariant()
        .Split([' ', '.', ',', '\'', ':', ';', '(', ')'], StringSplitOptions.RemoveEmptyEntries).Where(w => w.Length > 4).ToHashSet();
}

/// <summary>
/// Fixed rules standing in for a language model, so the prototype runs offline and gives the same
/// answer every time. Its confidence values are invented.
/// </summary>
public sealed class ScriptedModel : IDispositionModel
{
    public string Name => "scripted-model";

    public Task<ModelOutput> ProposeAsync(ModelInput input, CancellationToken cancellationToken)
    {
        var errors = input.Issues.Where(i => i.Severity == Severity.Error).ToList();
        var output = input.Type switch
        {
            CaseType.ScreeningAlert => new ModelOutput(Disposition.Escalate, "The alert needs a sanctions officer: this agent does not clear name matches.", 0.9, Cite("SCR-")),
            _ when errors.Count > 0 => new(Disposition.RecommendRepair, string.Join(" ", errors.Select(e => $"{e.Problem} {e.Fix}")), 0.86, Cite("OPS-")),
            _ => new(Disposition.RecommendRelease, "No validation errors were found.", 0.8, Cite("OPS-")),
        };
        return Task.FromResult(output);

        List<string> Cite(string prefix) => input.Policies.Where(p => p.Id.StartsWith(prefix, StringComparison.Ordinal)).Select(p => p.Id).ToList();
    }
}
