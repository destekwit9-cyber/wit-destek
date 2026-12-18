# WIT Izleme sanal makinesi hazirligi (Hyper-V). Yonetici PowerShell'de:
#   iwr -useb https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit/hv.ps1 | iex
Write-Host "== FortiLogger servisleri ==" -ForegroundColor Yellow
Get-Service | Where-Object {$_.DisplayName -match "forti" -and $_.Status -ne "Running"} | Start-Service -ErrorAction SilentlyContinue
Get-Service | Where-Object {$_.DisplayName -match "forti"} | Select-Object DisplayName, Status | Format-Table -AutoSize

$iso = (Get-ChildItem C:\VM\*.iso -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if (-not $iso) { Write-Host "C:\VM icinde .iso bulunamadi!" -ForegroundColor Red; return }
Write-Host "ISO: $iso"

if (Get-VM -Name "WIT-Izleme" -ErrorAction SilentlyContinue) { Write-Host "WIT-Izleme zaten var, yeniden olusturulmadi." -ForegroundColor Yellow }
else {
  $nic = (Get-NetAdapter -Physical | Where-Object Status -eq Up | Select-Object -First 1).Name
  Write-Host "Ag karti: $nic  (ag 5-10 sn kesilebilir)"
  if (-not (Get-VMSwitch -Name "WIT-Dis" -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name "WIT-Dis" -NetAdapterName $nic -AllowManagementOS $true | Out-Null
  }
  New-VM -Name "WIT-Izleme" -Generation 2 -MemoryStartupBytes 512MB -NewVHDPath C:\VM\WIT-Izleme.vhdx -NewVHDSizeBytes 20GB -SwitchName "WIT-Dis" | Out-Null
  Set-VM -Name "WIT-Izleme" -DynamicMemory -MemoryMinimumBytes 512MB -MemoryMaximumBytes 1GB -ProcessorCount 2 -AutomaticStartAction Start -AutomaticStopAction ShutDown -CheckpointType Disabled
  Set-VMMemory -VMName "WIT-Izleme" -Priority 20
  Set-VMFirmware -VMName "WIT-Izleme" -SecureBootTemplate MicrosoftUEFICertificateAuthority
  Add-VMDvdDrive -VMName "WIT-Izleme" -Path $iso
  Set-VMFirmware -VMName "WIT-Izleme" -FirstBootDevice (Get-VMDvdDrive -VMName "WIT-Izleme")
}
Write-Host "== Sonuc ==" -ForegroundColor Yellow
Get-VM "WIT-Izleme" | Select-Object Name, State, ProcessorCount | Format-Table -AutoSize
Start-Sleep 5
Test-Connection 8.8.8.8 -Count 2 | Select-Object Address, ResponseTime | Format-Table -AutoSize
Write-Host "HAZIR. Simdi: Start-VM WIT-Izleme; vmconnect localhost WIT-Izleme" -ForegroundColor Green
