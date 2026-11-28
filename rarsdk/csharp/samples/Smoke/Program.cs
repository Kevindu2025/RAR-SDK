using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using RarSdk;

// End-to-end smoke test of the managed bindings against rarsdk.dll.
// Env: RARSDK_DLL (optional explicit path), RAR_EXE (optional external tester).
internal static class Program
{
    private static int _failures;

    private static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok   " : "  FAIL ") + what);
        if (!ok) _failures++;
    }

    private static int Main()
    {
        string? dll = Environment.GetEnvironmentVariable("RARSDK_DLL");
        if (!string.IsNullOrEmpty(dll)) RarNative.UseLibrary(dll);

        string dir = Path.Combine(Path.GetTempPath(), "rarsdk_cs_smoke");
        if (Directory.Exists(dir)) Directory.Delete(dir, true);
        Directory.CreateDirectory(dir);

        string arc = Path.Combine(dir, "test.rar");
        byte[] payload = new byte[300_000];
        new Random(1234).NextBytes(payload);
        byte[] text = System.Text.Encoding.UTF8.GetBytes(string.Concat(
            System.Linq.Enumerable.Repeat("the quick brown fox jumps over the lazy dog\n", 400)));

        Console.WriteLine("version " + RarArchive.Version);

        using (var w = RarWriter.Create(arc, new RarCreateOptions
               {
                   RecoveryPercent = 5,
                   RecoveryDataShards = 16,
                   RecoveryParityShards = 4
               }))
        {
            w.AddData("payload.bin", payload);
            w.AddData("text.txt", text);
            w.AddDirectory("docs");
        }
        Check(File.Exists(arc), "archive created");

        Check(RarArchive.IsArchive(arc, out _), "IsArchive");
        RarArchive.Test(arc);
        Check(true, "TestArchive");

        var entries = RarArchive.List(arc);
        Check(entries.Count == 3, "List count = 3 (got " + entries.Count + ")");
        bool dirOk = false, payloadOk = false;
        foreach (var e in entries)
        {
            if (e.IsDirectory && e.Name == "docs") dirOk = true;
            if (e.Name == "payload.bin" && e.UnpackedSize == (ulong)payload.Length) payloadOk = true;
        }
        Check(dirOk, "directory entry listed");
        Check(payloadOk, "payload size reported");

        Check(RarArchive.VerifyRecoveryRecord(arc) == 1, "recovery record valid");

        string outDir = Path.Combine(dir, "out");
        RarArchive.Extract(arc, outDir);
        byte[] got = File.ReadAllBytes(Path.Combine(outDir, "payload.bin"));
        Check(got.AsSpan().SequenceEqual(payload), "payload round-trip identical");

        // encrypted archive
        string enc = Path.Combine(dir, "enc.rar");
        using (var w = RarWriter.Create(enc, new RarCreateOptions
               {
                   Password = "P@ssw0rd-中文",
                   Flags = RarCreateFlags.EncryptFiles,
                   RecoveryPercent = 3
               }))
        {
            w.AddData("secret.bin", payload);
        }
        RarArchive.Test(enc, "P@ssw0rd-中文");
        Check(true, "encrypted TestArchive with password");
        bool pwRejected = false;
        try { RarArchive.Test(enc); }
        catch (RarException ex) { pwRejected = ex.IsPasswordError; }
        Check(pwRejected, "missing password rejected as password error");

        string encOut = Path.Combine(dir, "encout");
        RarArchive.Extract(enc, encOut, "P@ssw0rd-中文");
        Check(File.ReadAllBytes(Path.Combine(encOut, "secret.bin")).AsSpan().SequenceEqual(payload),
              "encrypted payload identical");

        // header encryption
        string hp = Path.Combine(dir, "hp.rar");
        using (var w = RarWriter.Create(hp, new RarCreateOptions
               {
                   Password = "hp-pass",
                   Flags = RarCreateFlags.EncryptHeaders | RarCreateFlags.EncryptFiles
               }))
        {
            w.AddData("h.txt", text);
        }
        RarArchive.Test(hp, "hp-pass");
        Check(true, "header-encrypted TestArchive");

        // exception surface
        try
        {
            RarArchive.Test(Path.Combine(dir, "missing.rar"));
            Check(false, "missing archive throws");
        }
        catch (RarException ex)
        {
            Check(ex.Code < 0, "missing archive throws RarException(" + ex.Code + ")");
        }

        Console.WriteLine(_failures == 0 ? "ALL OK" : (_failures + " failure(s)"));
        return _failures == 0 ? 0 : 1;
    }
}
