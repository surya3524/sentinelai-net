using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

namespace IsoCompact;

public enum Severity { Warning, Error }

/// <summary>Where a rule comes from, so a reader knows how much weight it carries.</summary>
public enum RuleBasis { Schema, Identifier, MarketPractice }

/// <summary>One problem in plain language: what is wrong, where, and how to fix it.</summary>
public sealed record Issue(string Code, Severity Severity, RuleBasis Basis, string Path, string Problem, string Fix);

public sealed record ValidationResult(IReadOnlyList<Issue> Issues)
{
    public bool IsValid => Issues.All(i => i.Severity != Severity.Error);
}

/// <summary>
/// Market-practice settings that change over time. Rules are dated because the same address
/// can be fine on one side of a release date and rejected on the other.
/// </summary>
public sealed record ValidationProfile(string Name, DateOnly? HybridAddressFrom)
{
    /// <summary>Message-level rules only, with no network-specific practice.</summary>
    public static ValidationProfile Generic { get; } = new("generic", null);

    /// <summary>Date from the Federal Reserve's November 2027 release FAQ, read December 2026. It has moved before.</summary>
    public static ValidationProfile Fedwire { get; } = new("fedwire", new DateOnly(2027, 11, 22));
}

/// <summary>
/// Checks a parsed message. This prototype covers a small, explicit set of rules and is not a
/// replacement for a network's own usage guideline or certification testing.
/// </summary>
public static partial class PacsValidator
{
    [GeneratedRegex("^[A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$")] private static partial Regex Bic();
    [GeneratedRegex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")] private static partial Regex Uetr();
    [GeneratedRegex("^[A-Z]{3}$")] private static partial Regex Currency();
    [GeneratedRegex("^[A-Z]{2}$")] private static partial Regex Country();
    [GeneratedRegex("^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")] private static partial Regex Iban();
    [GeneratedRegex(@"^[0-9]{1,18}(\.[0-9]{1,5})?$")] private static partial Regex Amount();

    private static readonly HashSet<string> NoMinorUnit = ["JPY", "KRW", "CLP", "VND", "ISK", "XAF", "XOF", "XPF", "UGX", "PYG"];
    private static readonly HashSet<string> ThreeMinorUnits = ["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"];

    /// <param name="asOf">The date the rules are applied for. Dated practice depends on it.</param>
    public static ValidationResult Validate(PaymentMessage message, ValidationProfile profile, DateOnly asOf)
    {
        var issues = new List<Issue>();
        var header = message.Kind == MessageKind.CustomerCreditTransfer ? "FIToFICstmrCdtTrf/GrpHdr" : "FICdtTrf/GrpHdr";

        Required(message.MessageId, $"{header}/MsgId", "message identification");
        MaxLength(message.MessageId, 35, $"{header}/MsgId", "message identification");
        Required(message.CreatedAt, $"{header}/CreDtTm", "creation date and time");
        Required(message.SettlementMethod, $"{header}/SttlmInf/SttlmMtd", "settlement method");
        Required(message.NumberOfTransactions, $"{header}/NbOfTxs", "number of transactions");

        if (message.NumberOfTransactions is { } declared &&
            (!int.TryParse(declared, NumberStyles.None, CultureInfo.InvariantCulture, out var count) || count != message.Transfers.Count))
            Error("IC002", RuleBasis.MarketPractice, $"{header}/NbOfTxs",
                $"The header says the message holds {declared} transaction(s), but it holds {message.Transfers.Count}.",
                "Correct the count, or check whether a transaction was lost when the file was built.");

        if (message.Transfers.Count == 0)
            Error("IC001", RuleBasis.Schema, header, "The message contains no credit transfer.", "Add at least one CdtTrfTxInf element.");

        foreach (var t in message.Transfers) CheckTransfer(t);
        return new ValidationResult(issues);

        void CheckTransfer(CreditTransfer t)
        {
            Required(t.EndToEndId, $"{t.Path}/PmtId/EndToEndId", "end-to-end identification");
            MaxLength(t.EndToEndId, 35, $"{t.Path}/PmtId/EndToEndId", "end-to-end identification");
            MaxLength(t.InstructionId, 35, $"{t.Path}/PmtId/InstrId", "instruction identification");

            if (t.Uetr is null)
                Warn("IC010", RuleBasis.MarketPractice, $"{t.Path}/PmtId/UETR", "There is no UETR, the unique reference used to track a payment between banks.",
                    "Add a lowercase version 4 UUID.");
            else if (!Uetr().IsMatch(t.Uetr))
                Error("IC011", RuleBasis.Identifier, $"{t.Path}/PmtId/UETR", $"'{t.Uetr}' is not a valid UETR.", "Use a lowercase version 4 UUID, such as the one your payment system generated for this wire.");

            CheckAmount(t);

            if (message.Kind == MessageKind.CustomerCreditTransfer)
            {
                Required(t.ChargeBearer, $"{t.Path}/ChrgBr", "charge bearer");
                if (t.ChargeBearer is not (null or "DEBT" or "CRED" or "SHAR" or "SLEV"))
                    Error("IC030", RuleBasis.Schema, $"{t.Path}/ChrgBr", $"'{t.ChargeBearer}' is not a charge bearer code.",
                        "Use DEBT (sender pays), CRED (receiver pays), SHAR (shared) or SLEV (as agreed). MT codes OUR, BEN and SHA are not accepted here.");
                RequiredPart(t.DebtorAgent, $"{t.Path}/DbtrAgt", "debtor's bank");
                RequiredPart(t.CreditorAgent, $"{t.Path}/CdtrAgt", "creditor's bank");
            }

            CheckParty(t.Debtor, $"{t.Path}/Dbtr", "debtor");
            CheckParty(t.Creditor, $"{t.Path}/Cdtr", "creditor");
            CheckAgent(t.DebtorAgent);
            CheckAgent(t.CreditorAgent);
            CheckIban(t.DebtorAccount, $"{t.Path}/DbtrAcct");
            CheckIban(t.CreditorAccount, $"{t.Path}/CdtrAcct");

            for (var i = 0; i < t.Remittance.Count; i++)
                MaxLength(t.Remittance[i], 140, $"{t.Path}/RmtInf/Ustrd[{i + 1}]", "remittance text");
        }

        void CheckAmount(CreditTransfer t)
        {
            var path = $"{t.Path}/IntrBkSttlmAmt";
            Required(t.Amount, path, "settlement amount");
            if (t.Amount is null) return;

            if (t.Currency is null || !Currency().IsMatch(t.Currency))
                Error("IC021", RuleBasis.Schema, path + "/@Ccy", $"The currency '{t.Currency ?? "(missing)"}' is not a three-letter code.", "Set the Ccy attribute, for example Ccy=\"USD\".");

            if (!Amount().IsMatch(t.Amount) || decimal.Parse(t.Amount, CultureInfo.InvariantCulture) <= 0)
            {
                Error("IC020", RuleBasis.Schema, path, $"'{t.Amount}' is not a positive amount.", "Use digits with a full stop for decimals and no thousands separators, for example 1250.00.");
                return;
            }

            var decimals = t.Amount.Contains('.') ? t.Amount.Length - t.Amount.IndexOf('.') - 1 : 0;
            var allowed = t.Currency is null ? 2 : NoMinorUnit.Contains(t.Currency) ? 0 : ThreeMinorUnits.Contains(t.Currency) ? 3 : 2;
            if (decimals > allowed)
                Error("IC022", RuleBasis.MarketPractice, path, $"{t.Currency} amounts have at most {allowed} decimal place(s), but '{t.Amount}' has {decimals}.", "Round the amount in the source system, not in the message.");
        }

        void CheckParty(Party? party, string path, string label)
        {
            RequiredPart(party, path, label);
            if (party is null) return;
            if (party.Institution is not null) { CheckAgent(party.Institution); return; }

            if (message.Kind == MessageKind.InstitutionCreditTransfer)
            {
                Error("IC040", RuleBasis.Schema, path, $"In a pacs.009 the {label} must be a financial institution, and no institution was found.",
                    "Identify the institution under FinInstnId, or use pacs.008 if the party is a customer.");
                return;
            }
            Required(party.Name, $"{path}/Nm", $"{label} name");
            MaxLength(party.Name, 140, $"{path}/Nm", $"{label} name");
            CheckAddress(party.Address);
        }

        void CheckAgent(Agent? agent)
        {
            if (agent is null) return;
            if (agent.Bic is null && agent.MemberId is null && agent.Name is null)
                Error("IC041", RuleBasis.MarketPractice, agent.Path, "The bank is not identified.", "Give a BIC, or a clearing member number such as a U.S. routing number.");
            if (agent.Bic is { } bic && !Bic().IsMatch(bic))
                Error("IC042", RuleBasis.Identifier, $"{agent.Path}/BICFI", $"'{bic}' does not have the shape of a BIC.", "A BIC has 8 or 11 characters: four for the bank, two for the country, two for the location and an optional three for the branch.");
            if (agent.ClearingSystem == "USABA" && !IsRoutingNumber(agent.MemberId))
                Error("IC043", RuleBasis.Identifier, $"{agent.Path}/ClrSysMmbId/MmbId", $"'{agent.MemberId ?? "(missing)"}' fails the U.S. routing number check.", "A routing number has nine digits and the last one is a check digit. Look for a mistyped or swapped digit.");
            CheckAddress(agent.Address);
        }

        void CheckAddress(PostalAddress? a)
        {
            if (a is null) return;
            if (a.Country is { } country && !Country().IsMatch(country))
                Error("IC050", RuleBasis.Schema, $"{a.Path}/Ctry", $"'{country}' is not a two-letter country code.", "Use the ISO code, for example US.");

            if (a.Format != AddressFormat.Unstructured && (a.Town is null || a.Country is null))
                Warn("IC051", RuleBasis.MarketPractice, a.Path, "The address is missing its town or its country in their own fields.", "Fill in TwnNm and Ctry.");

            if (profile.HybridAddressFrom is not { } from) return;
            if (a.Format == AddressFormat.Hybrid && asOf < from)
                Error("IC052", RuleBasis.MarketPractice, a.Path, $"The address mixes free-text lines with structured fields. The {profile.Name} profile does not accept that before {from:yyyy-MM-dd}.",
                    "Move the free-text lines into structured fields such as StrtNm, BldgNb and PstCd.");
            else if (a.Format == AddressFormat.Unstructured)
                Warn("IC053", RuleBasis.MarketPractice, a.Path, "The address is free text only, a format the industry is retiring.",
                    $"Send structured fields. Check the usage guideline for the {from:yyyy-MM-dd} release before relying on free text after that date.");
        }

        void CheckIban(string? account, string path)
        {
            // Other account numbers have no common check; only values with the shape of an IBAN are tested.
            if (account is not null && Iban().IsMatch(account) && !IbanChecksumOk(account))
                Error("IC044", RuleBasis.Identifier, path, $"'{account}' looks like an IBAN but its check digits are wrong.", "Compare it with the customer's instructions, looking for a mistyped digit.");
        }

        void Required(string? value, string path, string label)
        {
            if (value is null) Error("IC001", RuleBasis.Schema, path, $"The {label} is missing.", $"Fill in {path[(path.LastIndexOf('/') + 1)..]}.");
        }
        void RequiredPart(object? value, string path, string label)
        {
            if (value is null) Error("IC001", RuleBasis.Schema, path, $"The {label} is missing.", $"Add the {path[(path.LastIndexOf('/') + 1)..]} element.");
        }
        void MaxLength(string? value, int max, string path, string label)
        {
            if (value?.Length > max) Error("IC003", RuleBasis.Schema, path, $"The {label} has {value.Length} characters; the limit is {max}.", "Shorten it.");
        }
        void Error(string code, RuleBasis basis, string path, string problem, string fix) => issues.Add(new(code, Severity.Error, basis, path, problem, fix));
        void Warn(string code, RuleBasis basis, string path, string problem, string fix) => issues.Add(new(code, Severity.Warning, basis, path, problem, fix));
    }

    /// <summary>
    /// Validates raw XML against official schemas that the caller downloaded from iso20022.org.
    /// The schemas are not bundled; see docs/iso-compact.md for why.
    /// </summary>
    public static ValidationResult ValidateSchema(string xml, XmlSchemaSet schemas)
    {
        var document = PacsParser.Load(xml);
        var root = document.Descendants().FirstOrDefault(e => e.Name.LocalName == "Document") ?? document.Root!;

        // Without this check, XML in a namespace that has no loaded schema would pass silently.
        if (!schemas.Contains(root.Name.NamespaceName))
            return new([new("IC900", Severity.Error, RuleBasis.Schema, root.Name.LocalName,
                $"No schema is loaded for '{root.Name.NamespaceName}', so the message was not checked.", "Load the matching XSD from iso20022.org.")]);

        var issues = new List<Issue>();
        new XDocument(root).Validate(schemas, (sender, e) => issues.Add(new("IC901",
            e.Severity == XmlSeverityType.Error ? Severity.Error : Severity.Warning, RuleBasis.Schema,
            (sender as XElement)?.Name.LocalName ?? "Document", e.Message, "Compare the element with the published message definition.")));
        return new(issues);
    }

    public static bool IsRoutingNumber(string? value)
    {
        if (value is not { Length: 9 } || !value.All(char.IsAsciiDigit)) return false;
        int D(int i) => value[i] - '0';
        return (3 * (D(0) + D(3) + D(6)) + 7 * (D(1) + D(4) + D(7)) + D(2) + D(5) + D(8)) % 10 == 0;
    }

    private static bool IbanChecksumOk(string iban)
    {
        var remainder = 0;
        foreach (var c in iban[4..] + iban[..4])
            remainder = char.IsAsciiDigit(c) ? (remainder * 10 + (c - '0')) % 97 : (remainder * 100 + (c - 'A' + 10)) % 97;
        return remainder == 1;
    }
}
