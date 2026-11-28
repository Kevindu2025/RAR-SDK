# RarSdk — managed bindings for rarsdk.dll

C# wrapper around the SDK's C ABI. Two assemblies are produced from
`RarSdk.csproj`: `netstandard2.0` (for .NET Framework 4.6.1+, Unity, .NET
Core 2.x) and `net8.0` (adds the native-library resolver).

```
rarsdk/
  csharp/
    RarSdk.csproj          library project
    RarSdkNative.cs        P/Invoke surface (structs mirror rarsdk.h)
    RarSdk.cs              RarWriter / RarArchive / RarException
    README.md              this file
    samples/Smoke/         end-to-end test app (net10.0)
```

## Native DLL

`rarsdk.dll` is located by the normal `DllImport("rarsdk")` rules: app
directory, `PATH`, or `runtimes/<rid>/native/`. To ship it with a NuGet
package, put the DLL at `runtimes/win-x64/native/rarsdk.dll`.

When the DLL lives somewhere else, bind it once at startup (net8.0 target):

```csharp
RarNative.UseLibrary(@"C:\tools\rarsdk\rarsdk.dll");
```

The `netstandard2.0` build has no resolver API; there the DLL must be
resolvable through the default probing paths (or the host app can install its
own `DllImportResolver`). The ABI is x64-only (the structs use pointer-sized
fields); `RarSdk` is intended for `win-x64`.

## Quick start

```csharp
using RarSdk;

using (var w = RarWriter.Create(@"out.rar", new RarCreateOptions
       {
           RecoveryPercent = 5,        // -rr5
           RecoveryDataShards = 16,    // forced layout; 0 = automatic
           RecoveryParityShards = 4
       }))
{
    w.AddFile(@"C:\data\report.pdf");           // streams from disk
    w.AddData("notes.txt", utf8Bytes);          // in-memory entry, no copy
    w.AddDirectory("docs");
}                                               // Close() writes ENDARC + RR

RarArchive.Test(@"out.rar");
foreach (var e in RarArchive.List(@"out.rar"))
    Console.WriteLine($"{e.Name} {e.UnpackedSize} {(e.IsDirectory ? "(dir)" : "")}");

RarArchive.Extract(@"out.rar", @"C:\restore");
```

Encryption:

```csharp
using (var w = RarWriter.Create(@"secret.rar", new RarCreateOptions
       {
           Password = "P@ssw0rd-中文",
           Flags = RarCreateFlags.EncryptFiles | RarCreateFlags.EncryptHeaders,
           RecoveryPercent = 3
       }))
{
    w.AddData("secret.bin", payload);
}

RarArchive.Extract(@"secret.rar", dest, "P@ssw0rd-中文");
```

## API

| Member | Purpose |
|---|---|
| `RarWriter.Create(path, options)` | open (overwrite) an archive |
| `AddFile(path, name?, method)` | add a file from disk |
| `AddData(name, byte[])` / `AddData(name, byte[], off, len)` | add memory without copying |
| `AddDirectory(name)` | directory entry |
| `Close()` / `Dispose()` | end block, RR, flush |
| `RarArchive.Test(path, pw?)` | full integrity test |
| `RarArchive.Extract(path, dir, pw?)` | extract everything |
| `RarArchive.List(path, pw?)` | entry table (no filesystem writes) |
| `RarArchive.IsArchive(path, out flags)` | signature sniff |
| `RarArchive.VerifyRecoveryRecord(path)` | 1 = RR present and consistent |
| `RarArchive.Version` / `ErrorString(code)` | diagnostics |

Every non-zero native return is thrown as `RarException` with `Code`,
`IsPasswordError`, `IsFormatError` and `IsUnsupported`.

## Semantics worth knowing

* `RarWriter` handles one archive and is **not thread-safe**. Use one writer
  per archive per thread; read-side statics are safe for concurrent use once
  the library is loaded.
* `Close()` frees the native writer even when it returns an error; the managed
  object is unusable afterwards.
* The recovery record is streamed: the archive prefix is re-read in 1 MiB
  chunks and parity is built batch by batch, so memory stays around
  `64 MiB + one record` regardless of archive size. Coverage is capped at
  4 GiB (CPU-bound: the GF(2^16) work grows with the square of the archive
  size because the record layout forces ND to grow).
* Only the published build's methods are available: `Store` always, LZ only
  when the DLL was compiled with the proprietary hook. PPMd is never accepted
  by the RAR5 writer (`RarException.IsUnsupported`).
* Passwords are UTF-16 strings; non-ASCII passwords work in both directions
  (the bridge converts to the ANSI code page UnRAR expects).
* `RecoveryPercent` above 100 is clamped by the native side; values are
  interpreted as percentages of the archive.
* Empty `byte[]` entries are written as valid empty files, matching WinRAR.

## Build and test

```bat
dotnet build rarsdk\csharp\RarSdk.csproj -c Release
dotnet run --project rarsdk\csharp\samples\Smoke\Smoke.csproj -c Release
```

The smoke app checks create/test/list/extract, encrypted and header-encrypted
archives, password errors and the recovery record, and needs `rarsdk.dll`
(set `RARSDK_DLL` to an explicit path or copy it next to the executable).
