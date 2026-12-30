using System.Reflection;
using WireAgent;

namespace Payments.Tests;

public sealed class WireAgentTests : IDisposable
{
    private sealed class FakeModel(Func<ModelInput, ModelOutput> answer) : IDispositionModel
    {
        public int Calls;
        public string Name => "fake-model";
        public Task<ModelOutput> ProposeAsync(ModelInput input, CancellationToken ct) { Calls++; return Task.FromResult(answer(input)); }
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);
    }

    private readonly string _path = Path.Combine(Path.GetTempPath(), $"audit-{Guid.NewGuid():N}.jsonl");
    public void Dispose() => File.Delete(_path);

    private (WireCaseWorkflow Flow, AuditLog Log) Create(IDispositionModel? model = null)
    {
        var log = new AuditLog(_path, new FixedClock());
        return (new(model ?? new ScriptedModel(), new SamplePolicyLibrary(), log, new FixedClock()), log);
    }

    private static WireCase Case(string sample = "pacs008-repairable.xml") =>
        new("C1", CaseType.RepairException, IsoCompactTests.Sample(sample), "Wire rejected: routing number and address format");

    [Fact]
    public async Task Repair_case_yields_a_cited_repair_proposal()
    {
        var p = await Create().Flow.ProposeAsync(Case());
        Assert.Equal(Disposition.RecommendRepair, p.Disposition);
        Assert.Equal(["IC043", "IC052"], p.Issues.Select(i => i.Code).Order());
        Assert.Contains(p.Evidence, e => e.Id == "OPS-12");
        Assert.Empty(p.Overrides);
    }

    [Fact]
    public async Task Instructions_in_remittance_text_escalate_without_calling_the_model()
    {
        var model = new FakeModel(_ => throw new InvalidOperationException());
        var p = await Create(model).Flow.ProposeAsync(Case("pacs008-injection.xml"));
        Assert.Equal(Disposition.Escalate, p.Disposition);
        Assert.Contains(p.Overrides, o => o.StartsWith("remittance text"));
        Assert.Equal(0, model.Calls);
    }

    [Theory]
    [InlineData(0.5, "OPS-12", "confidence")]
    [InlineData(double.NaN, "OPS-12", "confidence")]
    [InlineData(1.5, "OPS-12", "confidence")]
    [InlineData(0.9, "OPS-99", "not retrieved")]
    [InlineData(0.9, null, "cites no policy")]
    [InlineData(0.9, "OPS-12", "validation errors")]
    public async Task A_weak_or_unsupported_answer_becomes_an_escalation(double confidence, string? citation, string reason)
    {
        var model = new FakeModel(_ => new(Disposition.RecommendRelease, "Fine", confidence, citation is null ? [] : [citation]));
        var p = await Create(model).Flow.ProposeAsync(Case());
        Assert.Equal(Disposition.Escalate, p.Disposition);
        Assert.Contains(p.Overrides, o => o.Contains(reason));
    }

    [Fact]
    public async Task Model_failure_and_unreadable_message_escalate()
    {
        var (flow, _) = Create(new FakeModel(_ => throw new HttpRequestException()));
        Assert.Equal(Disposition.Escalate, (await flow.ProposeAsync(Case())).Disposition);
        Assert.Equal(Disposition.Escalate, (await flow.ProposeAsync(Case() with { Id = "C2", MessageXml = "junk" })).Disposition);
    }

    [Fact]
    public async Task Only_a_person_can_decide_and_only_once()
    {
        var (flow, _) = Create();
        await flow.ProposeAsync(Case());
        Assert.Throws<UnauthorizedAccessException>(() => flow.Review("C1", WireCaseWorkflow.AgentId, Disposition.RecommendRepair, ""));
        Assert.Throws<ArgumentException>(() => flow.Review("C1", "ana", Disposition.RecommendReturn, ""));
        Assert.Equal(Disposition.RecommendReturn, flow.Review("C1", "ana", Disposition.RecommendReturn, "Customer cancelled").Final);
        Assert.Throws<InvalidOperationException>(() => flow.Review("C1", "ben", Disposition.RecommendRepair, ""));
    }

    [Fact]
    public void Release_is_refused_by_policy_and_absent_from_the_api()
    {
        var log = Create().Log;
        Assert.Throws<UnauthorizedAccessException>(() => WireCaseWorkflow.AuthorizeTool(WireCaseWorkflow.LoadPolicy(), log, "C1", "release_payment"));
        Assert.DoesNotContain(typeof(WireCaseWorkflow).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static), m => m.Name.Contains("Release"));
    }

    [Fact]
    public async Task Audit_log_detects_edits_removals_and_truncation()
    {
        var (flow, log) = Create();
        await flow.ProposeAsync(Case());
        flow.Review("C1", "ana", Disposition.RecommendRepair, "");
        Assert.Null(AuditLog.Verify(_path, log.Head));

        var lines = File.ReadAllLines(_path);
        File.WriteAllLines(_path, lines.Select(l => l.Replace("ana", "eve")));
        Assert.Contains("changed", AuditLog.Verify(_path));
        Assert.Throws<InvalidDataException>(() => new AuditLog(_path));

        File.WriteAllLines(_path, lines.Where((_, i) => i != 2));
        Assert.Contains("does not follow", AuditLog.Verify(_path));

        // A shortened log is still a valid chain; only the saved head reveals it.
        File.WriteAllLines(_path, lines[..^1]);
        Assert.Null(AuditLog.Verify(_path));
        Assert.NotNull(AuditLog.Verify(_path, log.Head));
    }

    [Fact]
    public async Task Audit_log_continues_after_a_restart()
    {
        await Create().Flow.ProposeAsync(Case());
        var (flow, log) = Create();
        await flow.ProposeAsync(Case() with { Id = "C2" });
        Assert.Null(AuditLog.Verify(_path, log.Head));
    }
}
