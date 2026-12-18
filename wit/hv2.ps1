# WIT-Izleme: bellegi 512MB-1GB degiskene cek, MAC adresini sabitle (sanal makine 1 dk kapanir)
#   iwr -useb https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit/hv2.ps1 | iex
$vm = "WIT-Izleme"
Write-Host "Sanal makine kapatiliyor..." -ForegroundColor Yellow
Stop-VM $vm
$mac = (Get-VMNetworkAdapter -VMName $vm).MacAddress
Set-VMNetworkAdapter -VMName $vm -StaticMacAddress $mac
Set-VM $vm -DynamicMemory -MemoryStartupBytes 512MB -MemoryMinimumBytes 512MB -MemoryMaximumBytes 1GB
Set-VMMemory -VMName $vm -Priority 20
Start-VM $vm
Get-VM $vm | Select-Object Name, State, DynamicMemoryEnabled, MemoryStartup | Format-Table -AutoSize
$m = ($mac -split '(..)' | Where-Object {$_}) -join ':'
Write-Host "MAC (FortiGate rezervasyonu icin): $m" -ForegroundColor Green
Get-Service | Where-Object {$_.DisplayName -match "forti"} | Select-Object DisplayName, Status | Format-Table -AutoSize
