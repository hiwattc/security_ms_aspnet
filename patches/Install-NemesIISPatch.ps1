<#
.SYNOPSIS
  CVE-2026-142748 (NemesIIS, .NET Framework) + CVE-2026-105519 (IIS, 2026-12-10 OOB) 패치를
  Windows Server 버전/.NET Framework 버전에 맞게 골라 설치합니다.
  순서: IIS OOB OS 누적 업데이트(버전폴더\IIS-OOB-20261210\) -> .NET Framework 업데이트.
  -SkipIisOob 를 주면 12/10 OOB 는 건너뛰고 .NET 패치만 설치합니다.
.DESCRIPTION
  이 스크립트를 patches 폴더(버전별 하위 폴더 포함) 루트에 두고 관리자 PowerShell에서 실행하십시오.
  -WhatIf 로 실행하면 어떤 파일을 설치할지 출력만 합니다.
  설치 후 재부팅이 필요합니다(-Restart 지정 시 자동 재부팅).
  기본 설치 방식은 DISM(진행률 표시, Windows Update 사전 검사 없음)입니다.
  -UseWusa 를 주면 wusa.exe 로 설치합니다(WU 사전 검사 때문에 오프라인/WSUS 서버에서 오래 멈춘 것처럼 보일 수 있음).
  -TimeoutMinutes(기본 60) 를 넘기면 경고 후 중단합니다. 로그: 스크립트 폴더\logs\
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Restart, [switch]$UseWusa, [int]$TimeoutMinutes = 60, [switch]$SkipIisOob)

$ErrorActionPreference = 'Stop'
$root  = $PSScriptRoot
$build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
$rel   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -EA SilentlyContinue).Release

$net = if ($rel -ge 533320) {'4.8.1'} elseif ($rel -ge 528040) {'4.8'} elseif ($rel -ge 394802) {'4.6.2-4.7.2'} else {'4.6.1 이하/미설치'}

# OS 빌드 -> (폴더, .NET 버전별 KB 목록)
$map = @{
  14393 = @{ Name='Windows Server 2016'; Dir='WindowsServer2016'; KB=@{ '4.8'=@('kb5134786','kb5137295'); '4.6.2-4.7.2'=@('kb5134786') } }
  17763 = @{ Name='Windows Server 2019'; Dir='WindowsServer2019'; KB=@{ '4.8'=@('kb5137289'); '4.6.2-4.7.2'=@('kb5137290') } }
  20348 = @{ Name='Windows Server 2022'; Dir='WindowsServer2022'; KB=@{ '4.8.1'=@('kb5137284'); '4.8'=@('kb5137287') } }
  26100 = @{ Name='Windows Server 2025'; Dir='WindowsServer2025'; KB=@{ '4.8.1'=@('kb5137282') } }
}

if (-not $map.ContainsKey($build)) { throw "지원 목록에 없는 OS 빌드: $build (MSRC에서 직접 확인 필요)" }
$m = $map[$build]
Write-Host "OS: $($m.Name) (build $build) / .NET Framework 4.x: $net (Release=$rel)"

$kbs = $m.KB[$net]
if (-not $kbs) { throw "$($m.Name) + .NET $net 조합의 KB가 정의되지 않았습니다. MSRC CVE-2026-142748 표를 확인하십시오." }

# 2026-12-10 IIS OOB (CVE-2026-105519): OS 누적 업데이트. 12/8 Patch Tuesday OS 수정도 포함.
# 2016 은 KB5143581 이 12/8 OS 누적 업데이트 KB5134786 을 대체하므로 KB5134786 은 건너뜀.
# 2025 는 체크포인트 업데이트 KB5043080 이 선행되어야 함(이미 설치돼 있으면 건너뜀).
$oob = @{ 14393=@('kb5143581'); 17763=@('kb5143582'); 20348=@('kb5143584'); 26100=@('kb5043080','kb5143580') }
$items = @()
if (-not $SkipIisOob) {
  if ($build -eq 14393) { $kbs = @($kbs | Where-Object { $_ -ne 'kb5134786' }) }
  $items += $oob[$build] | ForEach-Object { @{ KB=$_; Dir=(Join-Path $m.Dir 'IIS-OOB-20261210') } }
}
$items += $kbs | ForEach-Object { @{ KB=$_; Dir=$m.Dir } }
Write-Host ("설치 대상: " + (($items | ForEach-Object { $_.KB.ToUpper() }) -join ', '))

$needReboot = $false
$logDir = Join-Path $root 'logs'; New-Item -ItemType Directory -Force -Path $logDir | Out-Null

# 사전 점검: 대기 중인 재부팅 / 서비스 상태 (설치가 대기 상태로 멈추는 주요 원인)
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
  Write-Warning '이전 업데이트의 재부팅이 대기 중입니다. 먼저 재부팅한 뒤 다시 실행하십시오.'
  return
}
Get-Service TrustedInstaller, wuauserv -EA SilentlyContinue | ForEach-Object { Write-Host ("서비스 {0}: {1} / 시작유형 {2}" -f $_.Name, $_.Status, $_.StartType) }

Write-Host '설치된 패키지 목록 조회 중... (1~2분 걸릴 수 있음)'
$pkgs = @(Get-WindowsPackage -Online -EA SilentlyContinue | Where-Object PackageState -eq 'Installed')

foreach ($it in $items) {
  $kb = $it.KB
  $installed = $pkgs | Where-Object { $_.PackageName -match $kb }
  if ($installed -or (Get-HotFix -Id $kb.ToUpper() -EA SilentlyContinue)) { Write-Host "[$kb] 이미 설치됨 - 건너뜀"; continue }
  $f = Get-ChildItem (Join-Path $root $it.Dir) -Filter "*$kb*-x64*.msu" -EA SilentlyContinue | Select-Object -First 1
  if (-not $f) { throw "[$kb] 패치 파일을 찾을 수 없습니다: $($it.Dir)\*$kb*.msu (GitHub Release 에서 받아 이 폴더에 두십시오)" }
  if (-not $PSCmdlet.ShouldProcess($f.Name, $(if ($UseWusa) {'wusa 설치'} else {'DISM 설치'}))) { continue }

  $log = Join-Path $logDir ("{0}_{1:yyyyMMdd_HHmmss}.log" -f $kb, (Get-Date))
  Write-Host "[$kb] 설치 시작 $(Get-Date -Format 'HH:mm:ss'): $($f.Name)"
  Write-Host "[$kb] 로그: $log"
  if ($UseWusa) {
    $exe = 'wusa.exe'; $argList = "`"$($f.FullName)`" /quiet /norestart /log:`"$log.evtx`""
  } else {
    $exe = 'dism.exe'; $argList = "/Online /Add-Package /PackagePath:`"$($f.FullName)`" /NoRestart /Quiet /LogPath:`"$log`""
  }
  $p = Start-Process $exe -ArgumentList $argList -PassThru -NoNewWindow
  $null = $p.Handle  # ExitCode를 읽으려면 핸들을 미리 잡아야 함
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while (-not $p.WaitForExit(15000)) {
    $cpu = (Get-Process TiWorker -EA SilentlyContinue | Measure-Object CPU -Sum).Sum
    $logSize = if (Test-Path $log) { (Get-Item $log).Length } else { 0 }
    Write-Host ("[{0}] 진행 중... 경과 {1:mm\:ss} / TiWorker CPU {2:N0}s / 로그 {3:N0} bytes" -f $kb, $sw.Elapsed, $cpu, $logSize)
    if ($sw.Elapsed.TotalMinutes -ge $TimeoutMinutes) {
      Write-Warning "[$kb] $TimeoutMinutes 분 초과. $exe (PID $($p.Id)) 는 종료하지 않고 남겨 둡니다. 로그와 C:\Windows\Logs\CBS\CBS.log 를 확인하십시오."
      return
    }
  }
  $code = $p.ExitCode
  switch ($code) {
    0           { Write-Host "[$kb] 설치 완료 ($([int]$sw.Elapsed.TotalMinutes)분)" }
    3010        { Write-Host "[$kb] 설치 완료, 재부팅 필요 ($([int]$sw.Elapsed.TotalMinutes)분)"; $needReboot = $true }
    2359302     { Write-Host "[$kb] 이미 설치됨" }
    -2145124329 { Write-Warning "[$kb] 이 시스템에 적용 대상 아님(0x80240017)" }
    -2146498530 { Write-Warning "[$kb] 이 시스템에 적용 대상 아님(0x800F081E)" }
    default     { Write-Warning ("[{0}] 실패: exit code {1} (0x{1:X8}). 로그 확인: {2}" -f $kb, $code, $log) }
  }
}

if ($needReboot) {
  if ($Restart) { Restart-Computer -Force } else { Write-Warning '재부팅해야 패치가 적용됩니다.' }
}
