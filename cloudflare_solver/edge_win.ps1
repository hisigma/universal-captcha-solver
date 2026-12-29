# language: PowerShell, file: edge_win.ps1
# Win32 helper for the Cloudflare solver worker.
# Parks the dedicated browser window offscreen without activating it.
# With -ClickX/-ClickY: brings the window to (0,0), forces it to the foreground,
# verifies it really is foreground, performs a real click (SetCursorPos/mouse_event),
# parks the window again and restores the previously focused window.
param(
  [string]$ProfileMatch = 'cloudflare_profile',
  [int]$X = -2400,
  [int]$Y = 0,
  [int]$W = 1366,
  [int]$H = 900,
  [int]$ClickX = -1,
  [int]$ClickY = -1,
  [long]$RestoreFg = 0,
  [switch]$GetFg
)
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Wedge {
  [DllImport("user32.dll", SetLastError=true)] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
  public static void ForceForeground(IntPtr h) {
    uint pid;
    uint fgThread = GetWindowThreadProcessId(GetForegroundWindow(), out pid);
    uint curThread = GetCurrentThreadId();
    bool attached = false;
    if (fgThread != 0 && fgThread != curThread) attached = AttachThreadInput(curThread, fgThread, true);
    ShowWindow(h, 5);
    BringWindowToTop(h);
    SetForegroundWindow(h);
    if (attached) AttachThreadInput(curThread, fgThread, false);
  }
}
"@
$SWP_NOZORDER = 0x0004
$SWP_NOACTIVATE = 0x0010
$SWP_SHOWWINDOW = 0x0040
$SWP_PARK = $SWP_NOZORDER -bor $SWP_NOACTIVATE
$SW_SHOWNOACTIVATE = 4

function Get-BrowserHwnd {
  $procs = Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object {
    $_.CommandLine -match [regex]::Escape($ProfileMatch) -and $_.CommandLine -notmatch '--type='
  }
  foreach ($pr in $procs) {
    $gp = Get-Process -Id $pr.ProcessId -ErrorAction SilentlyContinue
    if ($gp -and $gp.MainWindowHandle -ne 0) { return $gp.MainWindowHandle }
  }
  return [IntPtr]::Zero
}

if ($GetFg) { Write-Output ([Wedge]::GetForegroundWindow().ToInt64()); exit 0 }

$hwnd = Get-BrowserHwnd
if ($hwnd -eq [IntPtr]::Zero) { Write-Output 'no-window'; exit 0 }

if ($ClickX -lt 0 -or $ClickY -lt 0) {
  # background mode: move offscreen without activating and without minimizing
  [Wedge]::SetWindowPos($hwnd, [IntPtr]::Zero, $X, $Y, $W, $H, $SWP_PARK) | Out-Null
  [Wedge]::ShowWindow($hwnd, $SW_SHOWNOACTIVATE) | Out-Null
  if ($RestoreFg -ne 0 -and [Wedge]::GetForegroundWindow() -eq $hwnd) {
    [Wedge]::ForceForeground([IntPtr]$RestoreFg)
  }
  Write-Output 'parked'
  exit 0
}

# real click mode: remember current focus, bring browser to (0,0) and only click if it is foreground
$prev = [Wedge]::GetForegroundWindow()
[Wedge]::SetWindowPos($hwnd, [IntPtr]::Zero, 0, 0, $W, $H, $SWP_NOZORDER -bor $SWP_SHOWWINDOW) | Out-Null
[Wedge]::ForceForeground($hwnd)
Start-Sleep -Milliseconds 350
if ([Wedge]::GetForegroundWindow() -ne $hwnd) {
  [Wedge]::SetWindowPos($hwnd, [IntPtr]::Zero, $X, $Y, $W, $H, $SWP_PARK) | Out-Null
  [Wedge]::ShowWindow($hwnd, $SW_SHOWNOACTIVATE) | Out-Null
  if ($prev -ne [IntPtr]::Zero) { [Wedge]::SetForegroundWindow($prev) | Out-Null }
  Write-Output 'not-foreground'
  exit 0
}
[Wedge]::SetCursorPos($ClickX, $ClickY) | Out-Null
Start-Sleep -Milliseconds 180
[Wedge]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 80
[Wedge]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 200
# back to background and restore previous foreground window
[Wedge]::SetWindowPos($hwnd, [IntPtr]::Zero, $X, $Y, $W, $H, $SWP_PARK) | Out-Null
[Wedge]::ShowWindow($hwnd, $SW_SHOWNOACTIVATE) | Out-Null
if ($prev -ne [IntPtr]::Zero -and $prev -ne $hwnd) {
  [Wedge]::ForceForeground($prev)
}
Write-Output 'clicked'
