<#
.SYNOPSIS
  CVE-2026-142748 (NemesIIS) - Windows Server 버전/.NET Framework 버전에 맞는 2026-12 패치를 골라 설치합니다.
.DESCRIPTION
  이 스크립트를 patches 폴더(버전별 하위 폴더 포함) 루트에 두고 관리자 PowerShell에서 실행하십시오.
  -WhatIf 로 실행하면 어떤 파일을 설치할지 출력만 합니다.
  설치 후 재부팅이 필요합니다(-Restart 지정 시 자동 재부팅).
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Restart)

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

$needReboot = $false
foreach ($kb in $kbs) {
  if (Get-HotFix -Id $kb.ToUpper() -EA SilentlyContinue) { Write-Host "[$kb] 이미 설치됨 - 건너뜀"; continue }
  $f = Get-ChildItem (Join-Path $root $m.Dir) -Filter "*$kb*-x64*.msu" | Select-Object -First 1
  if (-not $f) { throw "[$kb] 패치 파일을 찾을 수 없습니다: $($m.Dir)\*$kb*.msu" }
  if ($PSCmdlet.ShouldProcess($f.Name, 'wusa 설치')) {
    Write-Host "[$kb] 설치 중: $($f.Name)"
    $p = Start-Process wusa.exe -ArgumentList "`"$($f.FullName)`" /quiet /norestart" -Wait -PassThru
    switch ($p.ExitCode) {
      0          { Write-Host "[$kb] 설치 완료" }
      3010       { Write-Host "[$kb] 설치 완료 (재부팅 필요)"; $needReboot = $true }
      2359302    { Write-Host "[$kb] 이미 설치됨" }
      -2145124329{ Write-Warning "[$kb] 이 시스템에 적용 대상 아님(0x80240017)" }
      default    { Write-Warning "[$kb] 실패: exit code $($p.ExitCode)" }
    }
  }
}

if ($needReboot) {
  if ($Restart) { Restart-Computer -Force } else { Write-Warning '재부팅해야 패치가 적용됩니다.' }
}
