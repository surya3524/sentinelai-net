# Payments tools: ISO-Compact and WireAgent

**Status: concept and early prototype. Not for production use, and not published to NuGet.**

Two open-source tools to lower the cost of ISO 20022 and of careful AI adoption for small and mid-sized U.S. banks and fintechs.

| Tool | What it is | Design |
|---|---|---|
| **ISO-Compact** | A small .NET library that reads pacs.008 and pacs.009 messages into typed objects, validates them and explains each problem in plain language. No dependencies beyond .NET. | [docs/iso-compact.md](docs/iso-compact.md) |
| **WireAgent** | A reference architecture for an AI agent that proposes how to handle a wire exception or screening alert. A person decides every case. The agent has no way to release funds. | [docs/wire-agent.md](docs/wire-agent.md) |

The development plan is in [docs/plan.md](docs/plan.md). Everything here is written from public specifications and uses synthetic data only.

## Why

The Fedwire Funds Service moved to ISO 20022 on July 14, 2025, in a single day. The work continues: the Federal Reserve has scheduled the next release for November 22, 2027, with a newer base version of the messages and support for hybrid postal addresses ([Fed FAQ](https://www.frbservices.org/resources/financial-services/wires/fedwire-services-frequently-asked-questions/november-2026-release-frequently-asked-questions/)). Each institution has to keep up with changes like these, whatever its size.

## Try it

Needs the .NET 9 SDK. From the repository root:

```bash
dotnet run --project payments/src/WireAgent.Demo
```

```bash
dotnet test payments/tests/Payments.Tests
```

The demo runs offline. A scripted stand-in takes the place of a language model.

## Layout

```
payments/
  docs/                 designs and plan
  samples/              synthetic pacs.008 and pacs.009 messages
  src/IsoCompact/       parser, validator, MT to MX tables
  src/WireAgent/        workflow, controls, audit log
  src/WireAgent.Demo/   three cases, end to end
  tests/                tests for both tools
```

License: MIT, the same as the rest of this repository.
