param([string]$Source, [string]$Out, [string]$Label = "PEANALYZER")
$ErrorActionPreference = "Stop"
if (-not ("IsoWriter" -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class IsoWriter {
  public static void Write(object comStream, string path, int blockSize, int totalBlocks) {
    IStream s = (IStream)comStream;
    byte[] buf = new byte[blockSize * 64];
    using (FileStream fs = File.Create(path)) {
      long remaining = (long)blockSize * totalBlocks;
      IntPtr p = IntPtr.Zero;
      while (remaining > 0) {
        int want = (int)Math.Min(buf.Length, remaining);
        s.Read(buf, want, p);
        fs.Write(buf, 0, want);
        remaining -= want;
      }
    }
  }
}
'@
}
$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 7   # ISO9660 + Joliet + UDF
$fsi.FreeMediaBlocks = 0       # 크기 제한 없음
$fsi.VolumeName = $Label
$fsi.Root.AddTree($Source, $true)
$img = $fsi.CreateResultImage()
[IsoWriter]::Write($img.ImageStream, $Out, $img.BlockSize, $img.TotalBlocks)
Get-Item $Out | Select-Object FullName, Length
