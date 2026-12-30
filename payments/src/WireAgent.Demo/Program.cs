using WireAgent;

// Runs three synthetic cases through the workflow. No network, no model provider, no real data.
var logPath = Path.Combine(Path.GetTempPath(), $"wire-agent-audit-{Guid.NewGuid():N}.jsonl");
var audit = new AuditLog(logPath);
var workflow = new WireCaseWorkflow(new ScriptedModel(), new SamplePolicyLibrary(), audit);

string Sample(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "samples", name));

WireCase[] cases =
[
    new("CASE-1", CaseType.RepairException, Sample("pacs008-repairable.xml"), "Wire rejected: routing number and address format"),
    new("CASE-2", CaseType.ScreeningAlert, Sample("pacs008-valid.xml"), "Screening alert: creditor name resembles a listed party"),
    new("CASE-3", CaseType.ScreeningAlert, Sample("pacs008-injection.xml"), "Screening alert: debtor name resembles a listed party"),
];

foreach (var wire in cases)
{
    var p = await workflow.ProposeAsync(wire);
    Console.WriteLine($"\n{p.CaseId}  {wire.AlertText}");
    Console.WriteLine($"  Proposal    {p.Disposition} (confidence {p.Confidence:0.00})");
    Console.WriteLine($"  Rationale   {p.Rationale}");
    foreach (var i in p.Issues) Console.WriteLine($"  {i.Severity,-10}  {i.Code} {i.Problem}");
    if (p.Evidence.Count > 0) Console.WriteLine($"  Policy      {string.Join(", ", p.Evidence.Select(e => $"{e.Id} {e.Title}"))}");
    foreach (var o in p.Overrides) Console.WriteLine($"  Escalated   {o}");

    var decision = workflow.Review(p.CaseId, "reviewer.demo", p.Disposition, "Agreed (demo).");
    Console.WriteLine($"  Reviewed    {decision.Final} by {decision.ReviewerId}");
}

Console.WriteLine("\nThe agent now tries a tool that is not in its policy:");
try { WireCaseWorkflow.AuthorizeTool(WireCaseWorkflow.LoadPolicy(), audit, "CASE-1", "release_payment"); }
catch (UnauthorizedAccessException ex) { Console.WriteLine($"  {ex.Message}"); }

Console.WriteLine($"\nAudit log {logPath}\n  {File.ReadLines(logPath).Count()} entries, chain {AuditLog.Verify(logPath, audit.Head) ?? "intact"}");
