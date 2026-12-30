using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace IsoCompact;

/// <summary>The input is not a message this library can read.</summary>
public sealed class IsoParseException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Reads pacs.008 and pacs.009 XML into typed objects. Parsing does not validate; see <see cref="PacsValidator"/>.</summary>
public static partial class PacsParser
{
    private const long MaxCharacters = 5_000_000;

    [GeneratedRegex(@"^urn:iso:std:iso:20022:tech:xsd:(pacs\.00[89]\.001\.\d{2})$")]
    private static partial Regex Namespace();

    public static PaymentMessage Parse(string xml)
    {
        var document = Load(xml);

        // The message may stand alone or sit in an envelope next to a business application header.
        var root = document.Descendants().FirstOrDefault(e => e.Name.LocalName == "Document" && Namespace().IsMatch(e.Name.NamespaceName))
            ?? throw new IsoParseException(
                "No pacs.008 or pacs.009 document was found. Expected a <Document> element whose namespace is like 'urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08'.");

        var definition = Namespace().Match(root.Name.NamespaceName).Groups[1].Value;
        var kind = definition.StartsWith("pacs.008", StringComparison.Ordinal) ? MessageKind.CustomerCreditTransfer : MessageKind.InstitutionCreditTransfer;
        var bodyName = kind == MessageKind.CustomerCreditTransfer ? "FIToFICstmrCdtTrf" : "FICdtTrf";
        var body = root.Child(bodyName)
            ?? throw new IsoParseException($"The {definition} document has no <{bodyName}> element.");

        var header = body.Child("GrpHdr");
        var transfers = body.Children("CdtTrfTxInf").Select((tx, i) => ReadTransfer(tx, kind, $"{bodyName}/CdtTrfTxInf[{i + 1}]")).ToList();

        return new PaymentMessage(kind, definition,
            header.Text("MsgId"), header.Text("CreDtTm"), header.Text("NbOfTxs"), header.Text("SttlmInf", "SttlmMtd"), transfers);
    }

    internal static XDocument Load(string xml)
    {
        // Payment files come from outside: no DTDs, no external entities, bounded size.
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxCharacters,
        };
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            return XDocument.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new IsoParseException($"The input is not acceptable XML (line {ex.LineNumber}): {ex.Message}", ex);
        }
    }

    private static CreditTransfer ReadTransfer(XElement tx, MessageKind kind, string path)
    {
        var amount = tx.Child("IntrBkSttlmAmt");
        return new CreditTransfer(path,
            tx.Text("PmtId", "InstrId"), tx.Text("PmtId", "EndToEndId"), tx.Text("PmtId", "UETR"),
            amount?.Value.Trim(), amount?.Attribute("Ccy")?.Value, tx.Text("IntrBkSttlmDt"), tx.Text("ChrgBr"),
            ReadParty(tx.Child("Dbtr"), kind, path + "/Dbtr"), ReadAccount(tx.Child("DbtrAcct")),
            ReadAgent(tx.Child("DbtrAgt"), path + "/DbtrAgt"),
            ReadAgent(tx.Child("CdtrAgt"), path + "/CdtrAgt"),
            ReadParty(tx.Child("Cdtr"), kind, path + "/Cdtr"), ReadAccount(tx.Child("CdtrAcct")),
            tx.Child("RmtInf").Children("Ustrd").Select(e => e.Value.Trim()).ToList());
    }

    private static Party? ReadParty(XElement? e, MessageKind kind, string path)
    {
        if (e is null) return null;
        if (kind == MessageKind.CustomerCreditTransfer)
            return new Party(path, e.Text("Nm"), ReadAddress(e.Child("PstlAdr"), path + "/PstlAdr"));

        var institution = ReadAgent(e, path);
        return new Party(path, institution?.Name, institution?.Address, institution);
    }

    private static Agent? ReadAgent(XElement? e, string path)
    {
        var id = e.Child("FinInstnId");
        if (id is null) return null;
        path += "/FinInstnId";
        var member = id.Child("ClrSysMmbId");
        return new Agent(path, id.Text("BICFI"), member.Text("ClrSysId", "Cd"), member.Text("MmbId"), id.Text("Nm"),
            ReadAddress(id.Child("PstlAdr"), path + "/PstlAdr"));
    }

    private static string? ReadAccount(XElement? e) => e.Text("Id", "IBAN") ?? e.Text("Id", "Othr", "Id");

    private static PostalAddress? ReadAddress(XElement? e, string path) => e is null ? null : new PostalAddress(path,
        e.Text("StrtNm"), e.Text("PstCd"), e.Text("TwnNm"), e.Text("Ctry"),
        e.Children("AdrLine").Select(l => l.Value.Trim()).ToList(),
        e.Elements().Any(c => c.Name.LocalName is not ("AdrLine" or "AdrTp")));

    private static XElement? Child(this XElement? e, string name) => e?.Elements().FirstOrDefault(c => c.Name.LocalName == name);
    private static IEnumerable<XElement> Children(this XElement? e, string name) => e?.Elements().Where(c => c.Name.LocalName == name) ?? [];
    private static string? Text(this XElement? e, params string[] path)
    {
        foreach (var name in path) e = e.Child(name);
        return string.IsNullOrWhiteSpace(e?.Value) ? null : e.Value.Trim();
    }
}
