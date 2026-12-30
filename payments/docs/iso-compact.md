# ISO-Compact design

## Goal

A developer at a small bank or vendor can add one library, pass it a payment message, and learn what is wrong with it in words an operations person understands.

## Scope

| Area | Prototype today | Planned |
|---|---|---|
| Messages | pacs.008 and pacs.009 core fields | pacs.009 COV, pacs.004 returns, pacs.002 status |
| Validation | 20 checks listed below | Full Fedwire profile, then CBPR+ |
| Official schemas | Runs any XSD the caller supplies | Helper that fetches them from iso20022.org |
| MT to MX | Draft field tables for MT103 and MT202, not yet reviewed | Reviewed tables, then a converter that reports lost data |

Out of scope: sending messages, connecting to Fedwire or Swift, and sanctions screening.

## How it works

```
XML -> PacsParser -> PaymentMessage -> PacsValidator(profile, date) -> list of Issue
```

```csharp
var message = PacsParser.Parse(xml);
var result  = PacsValidator.Validate(message, ValidationProfile.Fedwire, asOf: today);

foreach (var i in result.Issues)
    Console.WriteLine($"{i.Code} {i.Path}: {i.Problem} {i.Fix}");
```

## Decisions

**Parsing never judges.** Amounts, dates and codes stay as the text found in the message. A malformed amount reaches the validator and gets an explanation, where a strict parser would only throw.

**Rules are dated.** Until the November 22, 2027 release, Fedwire accepts structured and unstructured addresses for key parties but not hybrid ones. From that release it accepts hybrid. The same message can be wrong one day and right the next, so `Validate` requires a date. The Fed has moved this date before, so it is one value in the profile.

**Every issue names its basis.** `Schema`, `Identifier` (BIC, IBAN, routing number, UETR) or `MarketPractice`. A reader can tell a hard format error from a convention.

**Official schemas are not bundled.** The ISO 20022 [IPR policy](https://www.iso20022.org/intellectual-property-rights) grants a royalty-free license to *use* the published information. Whether that covers shipping the XSD files under MIT is not clear, so callers supply them. A message with no matching schema fails the check; it never passes unchecked.

**Input is untrusted.** DTDs and external entities are refused and document size is capped.

## Checks in the prototype

| Code | Checks |
|---|---|
| IC001 – IC003 | Required fields, transaction count, field length |
| IC010, IC011 | UETR present and well formed |
| IC020 – IC022 | Amount, currency code, decimal places for the currency |
| IC030 | Charge bearer code |
| IC040 – IC044 | Institution in pacs.009, bank identified, BIC shape, U.S. routing number check digit, IBAN check digits |
| IC050 – IC053 | Country code, town and country present, hybrid and unstructured addresses by date |
| IC900, IC901 | Schema validation with caller-supplied XSDs |

A valid result means these checks passed. It does not mean a network will accept the message. Dates are read but not checked, and currency codes are tested for shape, not against the ISO 4217 list.

## Open questions

1. **Name.** "ISO" is a trademark of the International Organization for Standardization. Check whether "ISO-Compact" is acceptable before publishing a package.
2. **Fedwire usage guidelines** are on MyStandards under their own terms. Confirm which rules may be restated in open source.
3. **X9.** ASC X9's forum proposed exploring a lighter ISO 20022 subset in 2021. Find out where that work stands before defining another one.
