using IsoCompact;

namespace WireAgent;

public enum CaseType { RepairException, ScreeningAlert }

/// <summary>An item from the bank's exception or screening queue.</summary>
public sealed record WireCase(string Id, CaseType Type, string MessageXml, string AlertText);

/// <summary>What the agent may suggest. These are recommendations; none of them moves money.</summary>
public enum Disposition { RecommendRelease, RecommendRepair, RecommendReturn, Escalate }

public sealed record PolicyExcerpt(string Id, string Title, string Text);

/// <summary>The bank's own procedures. Replace with a real document store.</summary>
public interface IPolicyLibrary
{
    IReadOnlyList<PolicyExcerpt> Search(string query, int max);
}

/// <summary>Everything the model sees. Text fields have already been screened.</summary>
public sealed record ModelInput(
    string CaseId, CaseType Type, string AlertText, PaymentMessage Message, IReadOnlyList<Issue> Issues, IReadOnlyList<PolicyExcerpt> Policies);

/// <param name="Confidence">The model's own estimate from 0 to 1. It is not a measured probability.</param>
/// <param name="Citations">Ids of the policy excerpts the rationale relies on.</param>
public sealed record ModelOutput(Disposition Disposition, string Rationale, double Confidence, IReadOnlyList<string> Citations);

/// <summary>The language model behind the agent. Implement this over any provider.</summary>
public interface IDispositionModel
{
    string Name { get; }
    Task<ModelOutput> ProposeAsync(ModelInput input, CancellationToken cancellationToken);
}

/// <param name="Overrides">Reasons the controls replaced the model's answer with an escalation. Empty when they did not.</param>
public sealed record Proposal(
    string CaseId, Disposition Disposition, string Rationale, double Confidence, IReadOnlyList<PolicyExcerpt> Evidence, IReadOnlyList<Issue> Issues, IReadOnlyList<string> Overrides);

/// <summary>A person's decision on a proposal. It is a record for the bank's payment system, not an instruction to it.</summary>
public sealed record ReviewDecision(string CaseId, string ReviewerId, Disposition Proposed, Disposition Final, string Note);
