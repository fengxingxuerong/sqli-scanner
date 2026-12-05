param([string]$StopFile, [string]$LogFile, [int]$RootPid = 0)
# Watchdog v3: only counts visible console/terminal windows whose owner is a descendant
# of RootPid. Other sessions on the same desktop are logged as EXTERNAL and ignored.
# 来源：D:/WorkBuddy/2026-12-05-13-16-54/baseline/watchdog3.ps1（2026-12-05 基线体检）。
$src = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class WinWatch3 {
  public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  public static int Scan(HashSet<long> seen, bool baseline, List<string> found) {
    int vis = 0;
    EnumWindows(delegate(IntPtr h, IntPtr l) {
      if (!IsWindowVisible(h)) return true;
      StringBuilder sb = new StringBuilder(256);
      GetClassName(h, sb, 256);
      string cls = sb.ToString();
      if (cls != "ConsoleWindowClass" && cls != "CASCADIA_HOSTING_WINDOW_CLASS") return true;
      vis++;
      long id = h.ToInt64();
      if (seen.Add(id) && !baseline) {
        uint pid;
        GetWindowThreadProcessId(h, out pid);
        StringBuilder tb = new StringBuilder(512);
        GetWindowText(h, tb, 512);
        found.Add("hwnd=" + id + " hostpid=" + pid + " class=" + cls + " title=" + tb.ToString());
      }
      return true;
    }, IntPtr.Zero);
    return vis;
  }
}
"@
Add-Type -TypeDefinition $src
function Test-InTree([int]$pidNum) {
  if ($RootPid -le 0) { return $true }
  $cur = $pidNum
  for ($i = 0; $i -lt 32; $i++) {
    if ($cur -eq $RootPid) { return $true }
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$cur" -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    $cur = [int]$p.ParentProcessId
    if ($cur -le 0) { return $false }
  }
  return $false
}
$seen = New-Object 'System.Collections.Generic.HashSet[long]'
$found = New-Object 'System.Collections.Generic.List[string]'
$vis = [WinWatch3]::Scan($seen, $true, $found)
Add-Content -Path $LogFile -Value ("watchdog start " + (Get-Date -Format o) + " rootpid=" + $RootPid + " baseline=" + $seen.Count + " visibleNow=" + $vis) -Encoding UTF8
$polls = 0
$inTree = 0
while (-not (Test-Path $StopFile)) {
  $found.Clear()
  [void][WinWatch3]::Scan($seen, $false, $found)
  foreach ($f in $found) {
    $pidNum = 0
    $m = [regex]::Match($f, 'hostpid=(\d+)')
    if ($m.Success) { $pidNum = [int]$m.Groups[1].Value }
    $inside = Test-InTree $pidNum
    $detail = ""
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$pidNum" -ErrorAction SilentlyContinue
    if ($p) {
      $cl = [string]$p.CommandLine
      if ($cl.Length -gt 200) { $cl = $cl.Substring(0, 200) }
      $detail = "host=" + $p.Name + " parentpid=" + $p.ParentProcessId + " cmd=" + $cl
    } else { $detail = "host=already-exited" }
    if ($inside) {
      $inTree++
      Add-Content -Path $LogFile -Value ("NEW " + (Get-Date -Format o) + " " + $f + " " + $detail) -Encoding UTF8
    } else {
      Add-Content -Path $LogFile -Value ("EXTERNAL " + (Get-Date -Format o) + " " + $f + " " + $detail) -Encoding UTF8
    }
  }
  $polls++
  Start-Sleep -Milliseconds 100
}
Add-Content -Path $LogFile -Value ("watchdog stop " + (Get-Date -Format o) + " polls=" + $polls + " newVisibleConsoleWindowsInTree=" + $inTree) -Encoding UTF8
