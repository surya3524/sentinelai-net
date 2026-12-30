using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WireAgent;

public sealed record AuditEntry(long Sequence, DateTimeOffset At, string CaseId, string Actor, string Step, string Detail, string PreviousHash, string Hash);

/// <summary>
/// Append-only JSON Lines log in which each entry includes the hash of the one before it, so an
/// edited, removed or reordered entry is detectable. This makes the file tamper-evident, not
/// immutable: production use also needs write-once storage, and <see cref="Head"/> saved
/// somewhere else to detect a truncated or fully rewritten file.
/// </summary>
public sealed class AuditLog
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly string _path;
    private readonly TimeProvider _clock;
    private readonly Lock _gate = new();
    private long _next;

    public string Head { get; private set; } = Genesis;

    public AuditLog(string path, TimeProvider? clock = null)
    {
        _path = path;
        _clock = clock ?? TimeProvider.System;
        if (!File.Exists(path)) return;

        if (Verify(path) is { } problem) throw new InvalidDataException($"The audit log cannot be continued: {problem}");
        if (File.ReadLines(path).LastOrDefault() is { } last)
        {
            var entry = JsonSerializer.Deserialize<AuditEntry>(last)!;
            (_next, Head) = (entry.Sequence + 1, entry.Hash);
        }
    }

    /// <summary>Writes to disk before returning. If the write fails it throws, so the step it records does not go ahead.</summary>
    public void Append(string caseId, string actor, string step, object detail)
    {
        lock (_gate)
        {
            var draft = new AuditEntry(_next, _clock.GetUtcNow(), caseId, actor, step, JsonSerializer.Serialize(detail), Head, "");
            var entry = draft with { Hash = ComputeHash(draft) };
            using (var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read))
            {
                stream.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + "\n"));
                stream.Flush(flushToDisk: true);
            }
            _next++;
            Head = entry.Hash;
        }
    }

    /// <summary>Returns null when the chain is intact, otherwise a description of the first problem.</summary>
    /// <param name="expectedHead">The last known <see cref="Head"/>, kept outside the log.</param>
    public static string? Verify(string path, string? expectedHead = null)
    {
        var previous = Genesis;
        long sequence = 0;
        foreach (var line in File.ReadLines(path))
        {
            AuditEntry? entry;
            try { entry = JsonSerializer.Deserialize<AuditEntry>(line); }
            catch (JsonException) { entry = null; }

            if (entry is null) return $"entry {sequence} is not readable";
            if (entry.Sequence != sequence || entry.PreviousHash != previous) return $"entry {sequence} does not follow the one before it";
            if (entry.Hash != ComputeHash(entry)) return $"entry {sequence} was changed after it was written";
            previous = entry.Hash;
            sequence++;
        }
        return expectedHead is not null && expectedHead != previous ? "the log does not end at the expected entry" : null;
    }

    private static string ComputeHash(AuditEntry e) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(e with { Hash = "" }))));
}
