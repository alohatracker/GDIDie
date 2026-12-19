# Loaded only for a vault operation. This bridge is limited to GDIDie's own generic credential.
function Initialize-GdidVault {
    if ($env:OS -ne 'Windows_NT') { throw 'Requires Windows Credential Manager' }
    if ('GDIDie.V21.JevVault' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;

namespace GDIDie.V21 {
    public static class JevVault {
        private const string Target = "GDIDie/TypeSafe/Jev";
        private const uint Generic = 1, LocalMachine = 2;
        private const int Missing = 1168, MaxBytes = 2560;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Credential {
            public uint Flags, Type;
            public string TargetName, Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public uint BlobSize;
            public IntPtr Blob;
            public uint Persist, AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias, UserName;
        }

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool CredWriteW(ref Credential credential, uint flags);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool CredReadW(string target, uint type, uint flags, out IntPtr ptr);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool CredDeleteW(string target, uint type, uint flags);
        [DllImport("advapi32.dll", ExactSpelling=true)]
        private static extern void CredFree(IntPtr ptr);

        public static void Save(SecureString value) {
            if (value == null || value.Length == 0 || value.Length > MaxBytes/2)
                throw new ArgumentException("Invalid key length");
            Credential c = new Credential();
            c.Type = Generic;
            c.TargetName = Target;
            c.UserName = "TypeSafe";
            c.Persist = LocalMachine;
            c.BlobSize = (uint)value.Length * 2;
            c.Blob = Marshal.SecureStringToCoTaskMemUnicode(value);
            try {
                if (!CredWriteW(ref c, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            } finally { Marshal.ZeroFreeCoTaskMemUnicode(c.Blob); }
        }

        public static SecureString Read() {
            IntPtr ptr;
            if (!CredReadW(Target, Generic, 0, out ptr)) {
                int error = Marshal.GetLastWin32Error();
                if (error == Missing) return null;
                throw new Win32Exception(error);
            }
            try {
                Credential c = (Credential)Marshal.PtrToStructure(ptr, typeof(Credential));
                if (c.BlobSize < 2 || c.BlobSize > MaxBytes || c.BlobSize % 2 != 0 || c.Blob == IntPtr.Zero)
                    throw new InvalidOperationException("Invalid stored key");
                SecureString key = new SecureString();
                try {
                    for (int i=0; i<c.BlobSize; i+=2)
                        key.AppendChar((char)Marshal.ReadInt16(c.Blob, i));
                    key.MakeReadOnly();
                    return key;
                } catch { key.Dispose(); throw; }
                finally {
                    for (int i=0; i<c.BlobSize; i++) Marshal.WriteByte(c.Blob, i, 0);
                }
            } finally { CredFree(ptr); }
        }

        public static bool Remove() {
            if (CredDeleteW(Target, Generic, 0)) return true;
            int error = Marshal.GetLastWin32Error();
            if (error == Missing) return false;
            throw new Win32Exception(error);
        }
    }
}
'@
}
function Get-GdidVaultKey {
    Initialize-GdidVault
    [GDIDie.V21.JevVault]::Read()
}
function Save-GdidVaultKey([Security.SecureString]$Value) {
    Initialize-GdidVault
    [GDIDie.V21.JevVault]::Save($Value)
}
function Remove-GdidVaultKey {
    Initialize-GdidVault
    [GDIDie.V21.JevVault]::Remove()
}
function Test-GdidEnvironmentKey {
    ![string]::IsNullOrWhiteSpace($env:TYPESAFE_API_KEY)
}
function Get-GdidJevKey {
    if (Test-GdidEnvironmentKey) {
        return [Net.NetworkCredential]::new('', $env:TYPESAFE_API_KEY).SecurePassword
    }
    if ($env:OS -eq 'Windows_NT') { Get-GdidVaultKey }
}
