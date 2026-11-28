using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace RarSdk
{
    /// <summary>Compression methods accepted by the writer.</summary>
    public enum RarMethod : uint
    {
        /// <summary>No compression. The only method the published build supports.</summary>
        Store = 0,
        Fastest = 1,
        Normal = 2,
        Good = 3,
        Best = 4
    }

    /// <summary>Archive-wide creation flags (mirrors RARSDK_WF_*).</summary>
    [Flags]
    public enum RarCreateFlags : uint
    {
        None = 0,
        EncryptFiles = 0x01,
        EncryptHeaders = 0x02
    }

    /// <summary>Per-entry flags reported by <see cref="RarArchive.List"/>.</summary>
    [Flags]
    public enum RarEntryFlags : uint
    {
        None = 0,
        Directory = 1,
        Encrypted = 2,
        SplitBefore = 4,
        SplitAfter = 8,
        Solid = 16
    }

    /// <summary>Error raised for any non-zero RARSDK_E_* return code.</summary>
    public sealed class RarException : Exception
    {
        public RarException(int code) : base(Describe(code)) { Code = code; }
        public RarException(int code, string message) : base(message) { Code = code; }

        /// <summary>Negative RARSDK_E_* code.</summary>
        public int Code { get; }

        public bool IsPasswordError => Code == Native.E_PASSWORD;
        public bool IsUnsupported => Code == Native.E_UNSUPPORTED;
        public bool IsFormatError => Code == Native.E_FORMAT;

        internal static string Describe(int code)
        {
            try
            {
                IntPtr p = Native.rarsdk_ErrorString(code);
                if (p != IntPtr.Zero)
                {
                    string? s = Marshal.PtrToStringAnsi(p);
                    if (!string.IsNullOrEmpty(s)) return code + ": " + s;
                }
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            return "rarsdk error " + code;
        }

        internal static void Check(int code)
        {
            if (code < 0) throw new RarException(code);
        }

        internal static void CheckOk(int code)
        {
            if (code != Native.OK) throw new RarException(code);
        }
    }

    /// <summary>Options for <see cref="RarWriter.Create"/>.</summary>
    public sealed class RarCreateOptions
    {
        /// <summary>Required when any encryption flag is set.</summary>
        public string? Password { get; set; }

        public RarCreateFlags Flags { get; set; }

        /// <summary>PBKDF2 log2 iterations; 0 selects the SDK default (15).</summary>
        public uint KdfLog2 { get; set; }

        /// <summary>Recovery record size in percent of the archive (0 = none).</summary>
        public int RecoveryPercent { get; set; }

        /// <summary>Minimum data shards; 0 = automatic layout.</summary>
        public uint RecoveryDataShards { get; set; }

        /// <summary>Parity shards; 0 = derived from the data shard count.</summary>
        public uint RecoveryParityShards { get; set; }
    }

    /// <summary>One archive entry returned by <see cref="RarArchive.List"/>.</summary>
    public sealed class RarEntry
    {
        public string Name { get; internal set; } = string.Empty;
        public ulong UnpackedSize { get; internal set; }
        public ulong PackedSize { get; internal set; }
        public RarEntryFlags Flags { get; internal set; }
        public uint Crc32 { get; internal set; }
        public uint Method { get; internal set; }

        public bool IsDirectory => (Flags & RarEntryFlags.Directory) != 0;
        public bool IsEncrypted => (Flags & RarEntryFlags.Encrypted) != 0;
        public bool IsSolid => (Flags & RarEntryFlags.Solid) != 0;

        public override string ToString() =>
            (IsDirectory ? "[dir] " : "") + Name + " (" + UnpackedSize + " bytes)";
    }

    /// <summary>
    /// Streaming archive writer. One instance = one archive; call
    /// <see cref="Close"/> (or dispose) exactly once. Not thread-safe.
    /// </summary>
    public sealed class RarWriter : IDisposable
    {
        private IntPtr _handle;
        private IntPtr _arcName;      // native writer keeps this pointer until close
        private bool _closed;

        private RarWriter(IntPtr handle, IntPtr arcName)
        {
            _handle = handle;
            _arcName = arcName;
        }

        /// <summary>Creates (or overwrites) an archive.</summary>
        public static RarWriter Create(string archivePath, RarCreateOptions? options = null)
        {
            if (string.IsNullOrEmpty(archivePath)) throw new ArgumentNullException(nameof(archivePath));
            options ??= new RarCreateOptions();
            if (options.Flags != RarCreateFlags.None && string.IsNullOrEmpty(options.Password))
                throw new ArgumentException("a password is required when encryption is enabled", nameof(options));

            IntPtr pArc = Marshal.StringToHGlobalUni(archivePath);
            IntPtr pPw = IntPtr.Zero;
            try
            {
                if (!string.IsNullOrEmpty(options.Password))
                    pPw = Marshal.StringToHGlobalUni(options.Password);

                var cp = new Native.CreateParams
                {
                    arcName = pArc,
                    flags = (uint)options.Flags,
                    password = pPw,
                    kdfLg2 = options.KdfLog2,
                    rrPercent = (UIntPtr)(uint)Math.Max(0, options.RecoveryPercent),
                    rrND = options.RecoveryDataShards,
                    rrNR = options.RecoveryParityShards
                };

                IntPtr w = Native.rarsdk_CreateOpen(ref cp);
                if (w == IntPtr.Zero) throw new RarException(Native.E_IO, "cannot create archive: " + archivePath);
                return new RarWriter(w, pArc);
            }
            catch
            {
                Marshal.FreeHGlobal(pArc);
                throw;
            }
            finally
            {
                if (pPw != IntPtr.Zero) Marshal.FreeHGlobal(pPw);
            }
        }

        /// <summary>Adds a file from disk, streaming it from the source handle.</summary>
        public void AddFile(string sourcePath, string? nameInArchive = null,
                            RarMethod method = RarMethod.Store, bool addCrc32 = true)
        {
            ThrowIfClosed();
            if (string.IsNullOrEmpty(sourcePath)) throw new ArgumentNullException(nameof(sourcePath));

            IntPtr pSrc = Marshal.StringToHGlobalUni(sourcePath);
            IntPtr pName = IntPtr.Zero;
            try
            {
                if (nameInArchive != null) pName = Marshal.StringToHGlobalUni(nameInArchive);
                var ap = new Native.AddParams
                {
                    srcName = pSrc,
                    arcName = pName,
                    method = (uint)method,
                    addCrc32 = addCrc32 ? 1 : 0
                };
                RarException.Check(Native.rarsdk_CreateAddFile(_handle, ref ap));
            }
            finally
            {
                Marshal.FreeHGlobal(pSrc);
                if (pName != IntPtr.Zero) Marshal.FreeHGlobal(pName);
            }
        }

        /// <summary>Adds an in-memory entry.</summary>
        public void AddData(string nameInArchive, byte[] data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            AddData(nameInArchive, data, 0, data.Length);
        }

        /// <summary>Adds a slice of an in-memory buffer without copying it.</summary>
        public void AddData(string nameInArchive, byte[] data, int offset, int count)
        {
            ThrowIfClosed();
            if (nameInArchive == null) throw new ArgumentNullException(nameof(nameInArchive));
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (offset < 0 || count < 0 || offset + count > data.Length)
                throw new ArgumentOutOfRangeException(nameof(count));

            if (count == 0)
            {
                RarException.Check(Native.rarsdk_CreateAddData(_handle, nameInArchive, IntPtr.Zero, UIntPtr.Zero));
                return;
            }

            GCHandle pin = GCHandle.Alloc(data, GCHandleType.Pinned);
            try
            {
                IntPtr p = IntPtr.Add(pin.AddrOfPinnedObject(), offset);
                RarException.Check(Native.rarsdk_CreateAddData(_handle, nameInArchive, p, (UIntPtr)(uint)count));
            }
            finally
            {
                pin.Free();
            }
        }

        /// <summary>Adds a directory entry (no payload).</summary>
        public void AddDirectory(string name)
        {
            ThrowIfClosed();
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name));
            RarException.Check(Native.rarsdk_CreateAddDir(_handle, name));
        }

        /// <summary>Writes the end block, appends the recovery record and closes the file.</summary>
        public void Close()
        {
            if (_closed) return;
            _closed = true;
            IntPtr h = _handle;
            _handle = IntPtr.Zero;
            int rc;
            try
            {
                rc = Native.rarsdk_CreateClose(h);   // frees the native writer
            }
            finally
            {
                if (_arcName != IntPtr.Zero) { Marshal.FreeHGlobal(_arcName); _arcName = IntPtr.Zero; }
            }
            RarException.Check(rc);
        }

        public void Dispose() => Close();

        private void ThrowIfClosed()
        {
            if (_closed || _handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(RarWriter));
        }
    }

#if NETCOREAPP3_0_OR_GREATER
    /// <summary>
    /// Optional native-library binding helper (net8.0 target only). Call once at
    /// startup when rarsdk.dll does not sit next to the managed assembly.
    /// </summary>
    public static class RarNative
    {
        private static readonly object Gate = new object();
        private static bool _bound;

        public static bool IsRegistered => _bound;

        /// <summary>Binds DllImport("rarsdk") to an explicit DLL path.</summary>
        public static void UseLibrary(string dllPath)
        {
            if (string.IsNullOrEmpty(dllPath)) throw new ArgumentNullException(nameof(dllPath));
            lock (Gate)
            {
                if (_bound) return;
                NativeLibrary.SetDllImportResolver(typeof(RarNative).Assembly,
                    (name, assembly, searchPath) =>
                        name == Native.Dll ? NativeLibrary.Load(dllPath) : IntPtr.Zero);
                _bound = true;
            }
        }
    }
#endif

    /// <summary>Read-side helpers: test, extract, list, verify recovery records.</summary>
    public static class RarArchive
    {
        /// <summary>Native DLL version as returned by UnRAR (0x0E7 = 2.31 style).</summary>
        public static int Version => Native.rarsdk_GetDllVersion();

        /// <summary>Human-readable text for a RARSDK_E_* code.</summary>
        public static string ErrorString(int code) => RarException.Describe(code);

        public static bool IsArchive(string archivePath, out uint flags)
        {
            if (archivePath == null) throw new ArgumentNullException(nameof(archivePath));
            int rc = Native.rarsdk_IsArchive(archivePath, out flags);
            if (rc < 0) throw new RarException(rc);
            return rc == 0;
        }

        /// <summary>Full integrity test; throws on the first corrupted entry.</summary>
        public static void Test(string archivePath, string? password = null)
        {
            if (archivePath == null) throw new ArgumentNullException(nameof(archivePath));
            RarException.Check(Native.rarsdk_TestArchive(archivePath, password));
        }

        /// <summary>Extracts every entry below <paramref name="destinationDirectory"/>.</summary>
        public static void Extract(string archivePath, string destinationDirectory, string? password = null)
        {
            if (archivePath == null) throw new ArgumentNullException(nameof(archivePath));
            if (destinationDirectory == null) throw new ArgumentNullException(nameof(destinationDirectory));
            RarException.Check(Native.rarsdk_ExtractArchive(archivePath, destinationDirectory, password));
        }

        /// <summary>Reads the entry table without touching the filesystem.</summary>
        public static IReadOnlyList<RarEntry> List(string archivePath, string? password = null)
        {
            if (archivePath == null) throw new ArgumentNullException(nameof(archivePath));

            var entries = new List<RarEntry>();
            Native.EntryCallback cb = (user, name, unp, pack, flags, crc, method) =>
            {
                entries.Add(new RarEntry
                {
                    Name = name ?? string.Empty,
                    UnpackedSize = unp,
                    PackedSize = pack,
                    Flags = (RarEntryFlags)flags,
                    Crc32 = crc,
                    Method = method
                });
                return 0;
            };

            int rc = Native.rarsdk_ListArchive(archivePath, password, cb, IntPtr.Zero);
            GC.KeepAlive(cb);
            RarException.Check(rc);
            return entries;
        }

        /// <summary>
        /// Verifies the recovery record. Returns 1 when the record is present and
        /// consistent; throws when the archive has none or it is damaged.
        /// </summary>
        public static int VerifyRecoveryRecord(string archivePath)
        {
            if (archivePath == null) throw new ArgumentNullException(nameof(archivePath));
            int rc = Native.rarsdk_RecoverArchive(archivePath);
            if (rc < 0) throw new RarException(rc);
            return rc;
        }
    }
}
