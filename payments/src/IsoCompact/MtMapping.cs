namespace IsoCompact;

/// <summary>How cleanly an MT field moves to MX.</summary>
public enum MappingFit
{
    /// <summary>The value moves across unchanged or with a fixed code translation.</summary>
    Direct,
    /// <summary>One field splits into several, or free text must be interpreted.</summary>
    NeedsParsing,
    /// <summary>The target depends on the settlement arrangement or on agreement between the banks.</summary>
    DependsOnContext,
}

public sealed record FieldMapping(string MtField, string Meaning, string MxPath, MappingFit Fit, string? Note = null);

/// <summary>
/// Draft MT to MX field tables, relative to CdtTrfTxInf unless the path starts with GrpHdr.
/// Not yet reviewed against the industry translation rules.
/// </summary>
public static class MtMapping
{
    public static IReadOnlyList<FieldMapping> Mt103ToPacs008 { get; } =
    [
        new("20", "Sender's reference", "PmtId/InstrId", MappingFit.Direct),
        new("121 (block 3)", "UETR", "PmtId/UETR", MappingFit.Direct),
        new("23B", "Bank operation code", "PmtTpInf", MappingFit.DependsOnContext, "CRED carries no extra information in MX."),
        new("32A", "Value date, currency, amount", "IntrBkSttlmDt + IntrBkSttlmAmt/@Ccy + IntrBkSttlmAmt", MappingFit.NeedsParsing, "The MT decimal comma becomes a full stop."),
        new("33B", "Instructed currency and amount", "InstdAmt", MappingFit.NeedsParsing),
        new("36", "Exchange rate", "XchgRate", MappingFit.Direct, "Decimal comma becomes a full stop."),
        new("50a", "Ordering customer", "Dbtr + DbtrAcct", MappingFit.NeedsParsing, "Free-text name and address must be split; this is where most data is lost."),
        new("52a", "Ordering institution", "DbtrAgt", MappingFit.NeedsParsing),
        new("53a", "Sender's correspondent", "GrpHdr/SttlmInf/InstgRmbrsmntAgt", MappingFit.DependsOnContext),
        new("54a", "Receiver's correspondent", "GrpHdr/SttlmInf/InstdRmbrsmntAgt", MappingFit.DependsOnContext),
        new("56a", "Intermediary institution", "IntrmyAgt1", MappingFit.NeedsParsing),
        new("57a", "Account with institution", "CdtrAgt", MappingFit.NeedsParsing),
        new("59a", "Beneficiary customer", "Cdtr + CdtrAcct", MappingFit.NeedsParsing, "Same address problem as 50a."),
        new("70", "Remittance information", "RmtInf/Ustrd", MappingFit.Direct),
        new("71A", "Details of charges", "ChrgBr", MappingFit.Direct, "OUR = DEBT, BEN = CRED, SHA = SHAR."),
        new("71F / 71G", "Charges", "ChrgsInf", MappingFit.NeedsParsing),
        new("72", "Sender to receiver information", "InstrForCdtrAgt / InstrForNxtAgt", MappingFit.DependsOnContext, "Code words decide the target."),
    ];

    public static IReadOnlyList<FieldMapping> Mt202ToPacs009 { get; } =
    [
        new("20", "Transaction reference", "PmtId/InstrId", MappingFit.Direct),
        new("21", "Related reference", "PmtId/EndToEndId", MappingFit.Direct),
        new("121 (block 3)", "UETR", "PmtId/UETR", MappingFit.Direct),
        new("32A", "Value date, currency, amount", "IntrBkSttlmDt + IntrBkSttlmAmt/@Ccy + IntrBkSttlmAmt", MappingFit.NeedsParsing),
        new("52a", "Ordering institution", "Dbtr", MappingFit.NeedsParsing, "The institution is the debtor itself, not the debtor's agent."),
        new("53a / 54a", "Correspondents", "GrpHdr/SttlmInf", MappingFit.DependsOnContext),
        new("56a", "Intermediary", "IntrmyAgt1", MappingFit.NeedsParsing),
        new("57a", "Account with institution", "CdtrAgt", MappingFit.NeedsParsing),
        new("58a", "Beneficiary institution", "Cdtr", MappingFit.NeedsParsing),
        new("72", "Sender to receiver information", "InstrForCdtrAgt / InstrForNxtAgt", MappingFit.DependsOnContext),
    ];

    /// <summary>MT 71A code to MX charge bearer code.</summary>
    public static string ToChargeBearer(string mtCode) => mtCode switch
    {
        "OUR" => "DEBT",
        "BEN" => "CRED",
        "SHA" => "SHAR",
        _ => throw new ArgumentException($"'{mtCode}' is not an MT 71A code. Expected OUR, BEN or SHA.", nameof(mtCode)),
    };
}
