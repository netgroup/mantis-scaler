$FakeDiskName = "Samsung SSD 870 EVO 500GB"
$FakeCdRomName = "ASUS DRW-24D5MT"
$FakeController = "Intel(R) 300 Series Chipset Family SATA AHCI Controller"
$KeywordsToHide = @("QEMU", "Red Hat", "VirtIO", "VBOX", "VMware")

function Force-StealthValue {
    param ([string]$RegistryPath, [string]$ValueName, [string]$NewValue)
    if ($RegistryPath -match "HKEY_LOCAL_MACHINE\\(.*)") { $NetPath = $matches[1] } else { $NetPath = $RegistryPath.Replace("HKLM:\", "") }
    try {
        $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
        if ($null -eq $regKey) { return }
        $acl = $regKey.GetAccessControl(); $acl.SetOwner([System.Security.Principal.NTAccount]"Administrators"); $regKey.SetAccessControl($acl); $regKey.Close()
        $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
        $acl = $regKey.GetAccessControl(); $rule = New-Object System.Security.AccessControl.RegistryAccessRule("Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"); $acl.SetAccessRule($rule); $regKey.SetAccessControl($acl); $regKey.Close()
        Set-ItemProperty -Path $RegistryPath -Name $ValueName -Value $NewValue -ErrorAction Stop
    } catch {}
}

# Scan FriendlyName
$Devices = Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Enum" -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSPath -match "SCSI" -or $_.PSPath -match "USBSTOR" -or $_.PSPath -match "IDE" }
foreach ($dev in $Devices) {
    $friendlyName = (Get-ItemProperty -Path $dev.PSPath -Name "FriendlyName" -ErrorAction SilentlyContinue).FriendlyName
    if ($friendlyName) {
        foreach ($badWord in $KeywordsToHide) {
            if ($friendlyName -match $badWord) {
                $newName = $FakeDiskName
                if ($dev.PSPath -match "CdRom") { $newName = $FakeCdRomName }
                Force-StealthValue -RegistryPath $dev.PSPath -ValueName "FriendlyName" -NewValue $newName; break
            }
        }
    }
}

# Scan DeviceMap
$ScsiMapPath = "HKLM:\HARDWARE\DEVICEMAP\Scsi"
if (Test-Path $ScsiMapPath) {
    $Ports = Get-ChildItem -Path $ScsiMapPath -Recurse
    foreach ($port in $Ports) {
        $id = (Get-ItemProperty -Path $port.PSPath -Name "Identifier" -ErrorAction SilentlyContinue).Identifier
        if ($id -match "QEMU" -or $id -match "Red Hat" -or $id -match "VirtIO") {
             Force-StealthValue -RegistryPath $port.PSPath -ValueName "Identifier" -NewValue $FakeDiskName
        }
    }
}

$Path = "HKLM:\HARDWARE\DESCRIPTION\System"
$FakeBiosVer = "Dell Inc. A06"
$FakeVideoBios = "Intel(R) VBIOS"

Write-Host "Patching BIOS info..." -ForegroundColor Cyan

function Force-Set {
    param($Path, $Name, $Value)
    $NetPath = $Path.Replace("HKLM:\", "")
    $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
    $acl = $regKey.GetAccessControl(); $acl.SetOwner([System.Security.Principal.NTAccount]"Administrators"); $regKey.SetAccessControl($acl); $regKey.Close()
    $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
    $acl = $regKey.GetAccessControl(); $rule = New-Object System.Security.AccessControl.RegistryAccessRule("Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"); $acl.SetAccessRule($rule); $regKey.SetAccessControl($acl); $regKey.Close()

    Set-ItemProperty -Path $Path -Name $Name -Value $Value -ErrorAction SilentlyContinue
    Write-Host "Set $Name -> $Value" -ForegroundColor Green
}

# 1. SystemBiosVersion
Force-Set -Path $Path -Name "SystemBiosVersion" -Value $FakeBiosVer

# 2. VideoBiosVersion
Force-Set -Path $Path -Name "VideoBiosVersion" -Value $FakeVideoBios

# 3. SystemBiosDate
Force-Set -Path $Path -Name "SystemBiosDate" -Value "01/22/2023"

$FakeCpuName = "Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz"
Write-Host "Patching CPU info..." -ForegroundColor Cyan

$CpuList = Get-ChildItem -Path "HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor"
foreach ($cpu in $CpuList) {
    Set-ItemProperty -Path $cpu.PSPath -Name "ProcessorNameString" -Value $FakeCpuName -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $cpu.PSPath -Name "VendorIdentifier" -Value "GenuineIntel" -ErrorAction SilentlyContinue
}

Write-Host "Nome CPU cambiato in: $FakeCpuName" -ForegroundColor Green

# --- FAKE LOGS GENERATION ---
$TempPath = "$env:TEMP\NvidiaLogs"
if (-not (Test-Path $TempPath)) { New-Item -ItemType Directory -Force -Path $TempPath | Out-Null }

for ($i=1; $i -le 3; $i++) {
    $File = "$TempPath\TraceLog_$((Get-Random).ToString()).tmp"
    Set-Content -Path $File -Value "System trace log data sequence..."
    $OldTime = (Get-Date).AddMinutes(-120)
    (Get-Item $File).CreationTime = $OldTime
    (Get-Item $File).LastWriteTime = $OldTime
}