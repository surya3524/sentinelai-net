using System.Xml.Schema;
using IsoCompact;

namespace Payments.Tests;

public class IsoCompactTests
{
    private static readonly DateOnly Today = new(2026, 12, 29);
    internal static string Sample(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "samples", name));
    private static ValidationResult Check(string xml, DateOnly? asOf = null) => PacsValidator.Validate(PacsParser.Parse(xml), ValidationProfile.Fedwire, asOf ?? Today);
    private static string[] Codes(ValidationResult r) => r.Issues.Select(i => i.Code).ToArray();

    [Theory]
    [InlineData("pacs008-valid.xml", MessageKind.CustomerCreditTransfer)]
    [InlineData("pacs009-valid.xml", MessageKind.InstitutionCreditTransfer)]
    public void Valid_samples_parse_and_have_no_issues(string file, MessageKind kind)
    {
        Assert.Equal(kind, PacsParser.Parse(Sample(file)).Kind);
        Assert.Empty(Check(Sample(file)).Issues);
    }

    [Fact]
    public void Pacs008_is_read_into_typed_fields()
    {
        var t = Assert.Single(PacsParser.Parse(Sample("pacs008-valid.xml")).Transfers);
        Assert.Equal(("12500.00", "USD", "INV-1001"), (t.Amount, t.Currency, t.EndToEndId));
        Assert.Equal("Example Hardware LLC", t.Debtor!.Name);
        Assert.Equal("980000007", t.CreditorAgent!.MemberId);
        Assert.Equal(["Invoice 1001"], t.Remittance);
    }

    [Theory]
    [InlineData("<NbOfTxs>1<", "<NbOfTxs>2<", "IC002")]
    [InlineData("<ChrgBr>SHAR<", "<ChrgBr>SHA<", "IC030")]
    [InlineData("12500.00", "12,500.00", "IC020")]
    [InlineData("12500.00", "-1", "IC020")]
    [InlineData("12500.00", "12500.001", "IC022")]
    [InlineData("Ccy=\"USD\">12500.00", "Ccy=\"JPY\">12500.50", "IC022")]
    [InlineData("-48ba-", "-18ba-", "IC011")]
    [InlineData("980000007", "980000070", "IC043")]
    [InlineData("<EndToEndId>INV-1001</EndToEndId>", "", "IC001")]
    [InlineData("<Ctry>US<", "<Ctry>USA<", "IC050")]
    public void A_single_fault_is_reported(string find, string replace, string code)
    {
        var xml = Sample("pacs008-valid.xml");
        Assert.Contains(find, xml);
        var result = Check(xml.Replace(find, replace));
        Assert.Contains(code, Codes(result));
        Assert.False(result.IsValid);
        Assert.All(result.Issues, i => Assert.False(string.IsNullOrWhiteSpace(i.Fix)));
    }

    [Fact]
    public void Hybrid_address_is_rejected_before_the_release_and_accepted_from_that_day()
    {
        var xml = Sample("pacs008-repairable.xml").Replace("980000070", "980000007");
        Assert.Equal(["IC052"], Codes(Check(xml, new(2027, 11, 21))));
        Assert.Empty(Check(xml, new(2027, 11, 22)).Issues);
    }

    [Fact]
    public void Iban_check_digits_are_tested_but_other_accounts_are_left_alone()
    {
        string With(string iban) => Sample("pacs008-valid.xml").Replace("<Othr><Id>0007654321</Id></Othr>", $"<IBAN>{iban}</IBAN>");
        Assert.Empty(Check(With("GB82WEST12345698765432")).Issues);
        Assert.Equal(["IC044"], Codes(Check(With("GB82WEST12345698765423"))));
    }

    [Fact]
    public void Customer_party_in_pacs009_is_explained()
    {
        var xml = Sample("pacs009-valid.xml").Replace("<Dbtr><FinInstnId><BICFI>EXMPUS33</BICFI><Nm>Example Community Bank</Nm></FinInstnId></Dbtr>", "<Dbtr><Nm>A customer</Nm></Dbtr>");
        Assert.Equal(["IC040"], Codes(Check(xml)));
    }

    [Theory]
    [InlineData("not xml")]
    [InlineData("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.08\"/>")]
    [InlineData("<!DOCTYPE d [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\">&x;</Document>")]
    public void Unreadable_input_and_external_entities_are_refused(string xml) =>
        Assert.Throws<IsoParseException>(() => PacsParser.Parse(xml));

    [Fact]
    public void Schema_check_fails_when_no_matching_schema_is_loaded() =>
        Assert.Equal(["IC900"], Codes(PacsValidator.ValidateSchema(Sample("pacs008-valid.xml"), new XmlSchemaSet())));

    [Fact]
    public void Schema_check_reports_violations()
    {
        // A tiny stand-in schema; the official ones are not in this repository.
        var set = new XmlSchemaSet();
        const string ns = "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08";
        set.Add(ns, System.Xml.XmlReader.Create(new StringReader(
            $"""<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="{ns}" elementFormDefault="qualified"><xs:element name="Document"><xs:complexType><xs:sequence><xs:element name="A" type="xs:int"/></xs:sequence></xs:complexType></xs:element></xs:schema>""")));
        Assert.Empty(PacsValidator.ValidateSchema($"<Document xmlns=\"{ns}\"><A>1</A></Document>", set).Issues);
        Assert.Contains("IC901", Codes(PacsValidator.ValidateSchema($"<Document xmlns=\"{ns}\"><A>x</A></Document>", set)));
    }

    [Theory]
    [InlineData("OUR", "DEBT")]
    [InlineData("BEN", "CRED")]
    [InlineData("SHA", "SHAR")]
    public void Charge_codes_map(string mt, string mx) => Assert.Equal(mx, MtMapping.ToChargeBearer(mt));
}
