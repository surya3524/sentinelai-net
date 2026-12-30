namespace IsoCompact;

public enum MessageKind
{
    /// <summary>pacs.008, FI to FI customer credit transfer.</summary>
    CustomerCreditTransfer,
    /// <summary>pacs.009, financial institution credit transfer.</summary>
    InstitutionCreditTransfer,
}

public sealed record PaymentMessage(
    MessageKind Kind,
    /// <summary>For example <c>pacs.008.001.08</c>.</summary>
    string Definition,
    string? MessageId,
    string? CreatedAt,
    string? NumberOfTransactions,
    string? SettlementMethod,
    IReadOnlyList<CreditTransfer> Transfers);

/// <summary>
/// One credit transfer. Values are kept as the text found in the message, so that a malformed
/// value reaches the validator and is explained instead of failing the parse.
/// </summary>
public sealed record CreditTransfer(
    string Path,
    string? InstructionId,
    string? EndToEndId,
    string? Uetr,
    string? Amount,
    string? Currency,
    string? SettlementDate,
    string? ChargeBearer,
    Party? Debtor,
    string? DebtorAccount,
    Agent? DebtorAgent,
    Agent? CreditorAgent,
    Party? Creditor,
    string? CreditorAccount,
    IReadOnlyList<string> Remittance);

/// <summary>A debtor or creditor. In pacs.009 the party is itself an institution, so <see cref="Institution"/> is set.</summary>
public sealed record Party(string Path, string? Name, PostalAddress? Address, Agent? Institution = null);

public sealed record Agent(string Path, string? Bic, string? ClearingSystem, string? MemberId, string? Name, PostalAddress? Address);

public enum AddressFormat { Structured, Hybrid, Unstructured }

public sealed record PostalAddress(string Path, string? Street, string? PostCode, string? Town, string? Country, IReadOnlyList<string> Lines, bool HasStructuredFields)
{
    public AddressFormat Format =>
        Lines.Count == 0 ? AddressFormat.Structured
        : HasStructuredFields ? AddressFormat.Hybrid
        : AddressFormat.Unstructured;
}
