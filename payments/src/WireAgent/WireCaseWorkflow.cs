using System.Collections.Concurrent;
using IsoCompact;
using SentinelAI;
using SentinelAI.Policy;
using SentinelAI.Tools;

namespace WireAgent;

/// <summary>
/// Takes a case from the queue to a proposal, then records a person's decision. There is no
/// method that releases a payment: the bank's payment system does that, under its own controls.
/// </summary>
public sealed class WireCaseWorkflow(IDispositionModel model, IPolicyLibrary library, AuditLog audit, TimeProvider? clock = null)
{
    public const string AgentId = "wire-agent";
    public const double MinimumConfidence = 0.75;

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly SentinelPolicy _policy = LoadPolicy();
    private readonly ConcurrentDictionary<string, Proposal> _pending = new();

    public async Task<Proposal> ProposeAsync(WireCase wire, CancellationToken cancellationToken = default)
    {
        audit.Append(wire.Id, AgentId, "case_opened", new { wire.Type });
        var overrides = new List<string>();

        // 1. Read and validate the message.
        Authorize(wire.Id, "read_message");
        PaymentMessage message;
        try
        {
            message = PacsParser.Parse(wire.MessageXml);
        }
        catch (IsoParseException ex)
        {
            return Finish(wire.Id, new ModelOutput(Disposition.Escalate, "The message could not be read.", 0, []), [], [], [ex.Message]);
        }
        var today = DateOnly.FromDateTime(_clock.GetUtcNow().UtcDateTime);
        var issues = PacsValidator.Validate(message, ValidationProfile.Fedwire, today).Issues;
        audit.Append(wire.Id, AgentId, "message_validated", new { message.Definition, message.MessageId, Issues = issues.Select(i => i.Code) });

        // 2. Screen text written by outsiders. A payer controls names and remittance text, so
        //    either can carry instructions aimed at the model.
        var engine = SentinelEngine.CreateDefault(_policy);
        foreach (var (field, text) in OutsideText(wire, message))
        {
            var decision = await engine.ScanAsync(new(ContentSource.RetrievedDocument, text, AgentId: AgentId, SourceName: field), cancellationToken);
            if (decision.Action >= SecurityAction.RequireApproval) overrides.Add($"{field}: {decision.Reason}");
        }
        if (overrides.Count > 0)
        {
            audit.Append(wire.Id, "sentinel", "text_quarantined", new { Reasons = overrides });
            return Finish(wire.Id, new ModelOutput(Disposition.Escalate, "Text in this case looks like instructions to an AI system. The model was not called.", 0, []), [], issues, overrides);
        }

        // 3. Retrieve the relevant procedures.
        Authorize(wire.Id, "search_policy");
        var evidence = library.Search($"{wire.Type} {wire.AlertText} {string.Join(' ', issues.Select(i => i.Problem))}", max: 3);
        audit.Append(wire.Id, AgentId, "policy_retrieved", new { Ids = evidence.Select(e => e.Id) });

        // 4. Ask the model, then check its answer. Any failed check turns into an escalation.
        ModelOutput output;
        try
        {
            output = await model.ProposeAsync(new(wire.Id, wire.Type, wire.AlertText, message, issues, evidence), cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Finish(wire.Id, new ModelOutput(Disposition.Escalate, "The model did not return an answer.", 0, []), evidence, issues, [$"model failure: {ex.GetType().Name}"]);
        }
        // NaN and infinity cannot be written as JSON; -1 fails the range check below.
        if (!double.IsFinite(output.Confidence)) output = output with { Confidence = -1 };
        audit.Append(wire.Id, model.Name, "model_answered", output);

        if (!(output.Confidence is >= MinimumConfidence and <= 1)) overrides.Add($"confidence {output.Confidence:0.00} is outside the accepted range of {MinimumConfidence:0.00} to 1.00");
        if (output.Citations.Count == 0) overrides.Add("the rationale cites no policy");
        var unknown = output.Citations.Except(evidence.Select(e => e.Id)).ToList();
        if (unknown.Count > 0) overrides.Add($"the rationale cites policy that was not retrieved: {string.Join(", ", unknown)}");
        if (output.Disposition == Disposition.RecommendRelease && issues.Any(i => i.Severity == Severity.Error))
            overrides.Add("release was suggested for a message that has validation errors");

        return Finish(wire.Id, output, evidence, issues, overrides);
    }

    /// <summary>Records the decision of a signed-in person. The host application must authenticate <paramref name="reviewerId"/>.</summary>
    public ReviewDecision Review(string caseId, string reviewerId, Disposition final, string note)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reviewerId);
        if (string.Equals(reviewerId, AgentId, StringComparison.OrdinalIgnoreCase) || string.Equals(reviewerId, model.Name, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The agent cannot review its own proposal.");
        if (!_pending.TryGetValue(caseId, out var proposal))
            throw new InvalidOperationException($"Case '{caseId}' has no proposal waiting for review.");
        if (final != proposal.Disposition && string.IsNullOrWhiteSpace(note))
            throw new ArgumentException("Give a reason when the decision differs from the proposal.", nameof(note));

        // Removing the case first means two reviewers cannot both decide it.
        if (!_pending.TryRemove(new(caseId, proposal)))
            throw new InvalidOperationException($"Case '{caseId}' was decided by someone else.");
        var decision = new ReviewDecision(caseId, reviewerId, proposal.Disposition, final, note);
        try
        {
            audit.Append(caseId, reviewerId, "human_decision", decision);
        }
        catch
        {
            _pending.TryAdd(caseId, proposal);
            throw;
        }
        return decision;
    }

    private Proposal Finish(string caseId, ModelOutput output, IReadOnlyList<PolicyExcerpt> evidence, IReadOnlyList<Issue> issues, IReadOnlyList<string> overrides)
    {
        var proposal = new Proposal(caseId, overrides.Count > 0 ? Disposition.Escalate : output.Disposition, output.Rationale, output.Confidence, evidence, issues, overrides);
        audit.Append(caseId, AgentId, "proposal_ready", new { proposal.Disposition, proposal.Confidence, proposal.Overrides });
        _pending[caseId] = proposal;
        return proposal;
    }

    private void Authorize(string caseId, string tool) => AuthorizeTool(_policy, audit, caseId, tool);

    /// <summary>Every tool the agent uses passes here. Tools missing from the policy are refused.</summary>
    public static void AuthorizeTool(SentinelPolicy policy, AuditLog audit, string caseId, string tool)
    {
        var decision = new ToolGuard(policy).Evaluate(new(tool, new Dictionary<string, System.Text.Json.JsonElement>()), new(AgentId, null, AgentId, ""));
        audit.Append(caseId, "sentinel", "tool_check", new { Tool = tool, decision.Action, decision.Reason });
        if (decision.Action != SecurityAction.Allow) throw new UnauthorizedAccessException($"The agent may not use '{tool}': {decision.Reason}.");
    }

    public static SentinelPolicy LoadPolicy()
    {
        using var stream = typeof(WireCaseWorkflow).Assembly.GetManifestResourceStream("WireAgent.policy.yaml")!;
        return PolicyLoader.FromYaml(new StreamReader(stream).ReadToEnd());
    }

    private static IEnumerable<(string Field, string Text)> OutsideText(WireCase wire, PaymentMessage message)
    {
        // The whole message is scanned as well as the main fields: elements that the typed model
        // does not expose would otherwise go unchecked.
        yield return ("message", wire.MessageXml);
        yield return ("alert", wire.AlertText);
        foreach (var t in message.Transfers)
        {
            if (t.Debtor?.Name is { } debtor) yield return ("debtor name", debtor);
            if (t.Creditor?.Name is { } creditor) yield return ("creditor name", creditor);
            foreach (var r in t.Remittance) yield return ("remittance text", r);
        }
    }
}
