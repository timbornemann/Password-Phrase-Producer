using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.LocalTransfer;
using Xunit;
using Xunit.Abstractions;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class SyncAcceptanceTests(ITestOutputHelper output)
{
    [Fact]
    public void FirstComparisonHasNoDefaultAndAllowsTwelvePlusTwo()
    {
        var ids = Enumerable.Range(0, 14).Select(_ => Guid.NewGuid()).ToArray();
        VaultState Create(string value) => VaultState.FromPasswords(VaultKind.Password,
            ids.Select((id, i) => new PasswordVaultEntryDto { Id = id, Label = $"Record {i}", Password = value }));
        var a = Create("version-a");
        var b = Create("version-b");
        var operation = Guid.NewGuid();
        var device = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var draft = MergeEngine.Compare([a], [b], operation, now, device);
        Assert.False(draft.Complete);
        Assert.Equal(14, draft.Conflicts.Count);
        Assert.All(draft.Conflicts, c => { Assert.Null(c.Decision); Assert.Equal(MergeIssue.FirstSync, c.Issue); });
        var decisions = draft.Conflicts.ToDictionary(c => c.Key, _ => MergeChoice.Host);
        foreach (var conflict in draft.Conflicts.Take(2)) decisions[conflict.Key] = MergeChoice.Peer;
        var final = MergeEngine.Compare([a], [b], operation, now, device, decisions);
        Assert.True(final.Complete);
        var vault = Assert.Single(final.Vaults);
        Assert.Equal(12, vault.Passwords().Count(p => p.Password == "version-a"));
        Assert.Equal(2, vault.Passwords().Count(p => p.Password == "version-b"));
        Assert.Equal(14, vault.Trash.Count);
        var verified = MergeEngine.Compare([a], [b], operation, now, device, decisions);
        Assert.Equal(vault.Fingerprint(), verified.Vaults.Single().Fingerprint());
    }

    [Fact]
    public async Task LargeHistoryOnlyTransfersNewPayloads()
    {
        var host = Guid.NewGuid();
        var peer = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var passwords = VaultState.FromPasswords(VaultKind.Password, Enumerable.Range(0, 1000)
            .Select(i => new PasswordVaultEntryDto { Label = $"Example {i}", Password = "example", Notes = new string('x', 350) }));
        var revision = passwords.Passwords();
        foreach (var item in revision) item.Category = "example";
        passwords.UpdatePasswords(revision);
        var first = new DeviceSnapshot { Vaults = [passwords] };
        for (int i = 0; i < 2000; i++)
        {
            var id = Guid.NewGuid();
            first.History.Reports[id] = new SyncReport
            {
                OperationId = id, Started = now.AddHours(-i), HostDevice = host, HostName = "PC",
                PeerDevice = peer, PeerName = "Android", Completed = true,
                Host = new() { [VaultKind.Password] = new(0, 1, 0, 1, 0) },
                Peer = new() { [VaultKind.Password] = new(0, 0, 0, 0, 0) }
            };
        }
        var same = SnapshotJson.Copy(first);
        var updated = SnapshotJson.Copy(first);
        revision[0].Username = "updated";
        updated.Vaults.Single().UpdatePasswords(revision);

        await Measure("first", first, new(), 1000, 1000, 2000);
        await Measure("repeat", first, same, 0, 0, 0);
        await Measure("single", updated, same, 1, 1, 0);

        async Task Measure(string label, DeviceSnapshot left, DeviceSnapshot right, int items, int trash, int reports)
        {
            await using var channel = new DeviceChannel(new MemoryStream(), null, true,
                Guid.NewGuid(), RandomNumberGenerator.GetBytes(32), default);
            var timer = Stopwatch.StartNew();
            var index = DeviceIndex.Create(left, channel, default);
            var known = DeviceIndex.Create(right, channel, default);
            var delta = index.Delta(left, known);
            var indexBytes = JsonSerializer.SerializeToUtf8Bytes(index).Length;
            var payload = JsonSerializer.SerializeToUtf8Bytes(delta);
            Assert.Equal(items, delta.Vaults.Single().Items.Count);
            Assert.Equal(trash, delta.Vaults.Single().Trash.Count);
            Assert.Equal(reports, delta.History.Reports.Count);
            var reconstructed = index.Reconstruct(JsonSerializer.Deserialize<DeviceSnapshot>(payload)!, right, known, channel);
            Assert.Equal(left.Fingerprint(), reconstructed.Fingerprint());
            var result = SyncWorkspace.Compare(reconstructed, right, Guid.NewGuid(), now, host, peer, "PC", "Android");
            Assert.True(result.Preview.Complete);
            Assert.Equal(1000, result.Target.Vaults.Single().Items.Count);
            timer.Stop();
            using var process = Process.GetCurrentProcess();
            output.WriteLine($"{label} index={indexBytes} delta={payload.Length} ms={timer.ElapsedMilliseconds} peak={process.PeakWorkingSet64}");
        }
    }
}
