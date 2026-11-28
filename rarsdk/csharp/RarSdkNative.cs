using System;
using System.Runtime.InteropServices;

namespace RarSdk
{
    /// <summary>
    /// Raw P/Invoke surface of rarsdk.dll. Layouts mirror rarsdk.h exactly;
    /// strings are UTF-16 and are marshalled manually so the structs stay
    /// blittable and callers control the lifetime of every buffer.
    /// </summary>
    internal static class Native
    {
        internal const string Dll = "rarsdk";

        internal const int OK = 0;
        internal const int E_PARAM = -1;
        internal const int E_IO = -2;
        internal const int E_NOMEM = -3;
        internal const int E_FORMAT = -4;
        internal const int E_PASSWORD = -5;
        internal const int E_EXISTS = -6;
        internal const int E_WRITE = -7;
        internal const int E_RANGE = -8;
        internal const int E_INTERNAL = -9;
        internal const int E_UNSUPPORTED = -10;

        /// <summary>struct rarsdk_create_params (x64, size 48).</summary>
        [StructLayout(LayoutKind.Sequential)]
        internal struct CreateParams
        {
            public IntPtr arcName;
            public uint flags;
            public IntPtr password;
            public uint kdfLg2;
            public UIntPtr rrPercent;
            public uint rrND;
            public uint rrNR;
        }

        /// <summary>struct rarsdk_add_params (x64, size 72).</summary>
        [StructLayout(LayoutKind.Sequential)]
        internal struct AddParams
        {
            public IntPtr srcName;
            public IntPtr arcName;
            public IntPtr data;
            public UIntPtr dataSize;
            public uint method;
            public uint kdfLg2;
            public int addCrc32;
            public int isDir;
            public ulong mtime;
            public ulong ctime;
            public ulong atime;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        internal delegate int EntryCallback(IntPtr user, [MarshalAs(UnmanagedType.LPWStr)] string name,
                                            ulong unpacked, ulong packed, uint flags,
                                            uint crc32, uint method);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int rarsdk_GetDllVersion();

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr rarsdk_ErrorString(int code);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_IsArchive([MarshalAs(UnmanagedType.LPWStr)] string arcName, out uint flags);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_TestArchive([MarshalAs(UnmanagedType.LPWStr)] string arcName,
                                                      [MarshalAs(UnmanagedType.LPWStr)] string? password);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_ExtractArchive([MarshalAs(UnmanagedType.LPWStr)] string arcName,
                                                         [MarshalAs(UnmanagedType.LPWStr)] string destDir,
                                                         [MarshalAs(UnmanagedType.LPWStr)] string? password);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_RecoverArchive([MarshalAs(UnmanagedType.LPWStr)] string arcName);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_ListArchive([MarshalAs(UnmanagedType.LPWStr)] string arcName,
                                                      [MarshalAs(UnmanagedType.LPWStr)] string? password,
                                                      EntryCallback cb, IntPtr user);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern IntPtr rarsdk_CreateOpen(ref CreateParams p);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int rarsdk_CreateAddFile(IntPtr writer, ref AddParams ap);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_CreateAddData(IntPtr writer,
                                                        [MarshalAs(UnmanagedType.LPWStr)] string arcName,
                                                        IntPtr data, UIntPtr size);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int rarsdk_CreateAddDir(IntPtr writer,
                                                       [MarshalAs(UnmanagedType.LPWStr)] string dirName);

        [DllImport(Dll, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
        internal static extern int rarsdk_CreateClose(IntPtr writer);
    }
}
