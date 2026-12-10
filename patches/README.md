# CVE-2026-142748 (NemesIIS) Windows Server 버전별 패치 (2026-12, x64)

출처: MSRC CVRF `2026-Dec` 및 Microsoft Update Catalog (2026-12-08 릴리스).
파일명 끝의 40자리 값은 SHA1이며, 다운로드 시 일치 여부를 검증했습니다.

## 서버 버전 × .NET Framework 버전별 설치 대상

| Windows Server | OS 빌드 | 설치된 .NET Framework 4.x | 설치할 KB | 파일 | 수정 빌드 |
|---|---|---|---|---|---|
| **2016** | 14393 | 4.6.2 ~ 4.7.2 | **KB5134786** (OS 누적 업데이트 – 3.5/4.6.2~4.7.2 수정 포함) | [GitHub Release 2026-12](https://github.com/hiwattc/security_ms_aspnet/releases/tag/2026-12)에서 받아 `WindowsServer2016/`에 저장 (1.6GB, GitHub 100MB 제한으로 저장소 미포함) | 2.0.50727.8990 / 4.7.4152.0 |
| **2016** | 14393 | 4.8 | **KB5134786** + **KB5137295** | 위 파일 + `WindowsServer2016/windows10.0-kb5137295-x64-ndp48_….msu` | 4.8.4813.0 |
| **2019** | 17763 | 4.7.2 | **KB5137290** | `WindowsServer2019/windows10.0-kb5137290-x64_….msu` | 2.0.50727.9077 / 4.7.4152.0 |
| **2019** | 17763 | 4.8 | **KB5137289** | `WindowsServer2019/windows10.0-kb5137289-x64-ndp48_….msu` | 2.0.50727.9077 / 4.8.4813.0 |
| **2022** | 20348 | 4.8 | **KB5137287** | `WindowsServer2022/windows10.0-kb5137287-x64-ndp48_….msu` | 2.0.50727.9192 / 4.8.4813.0 |
| **2022** | 20348 | 4.8.1 | **KB5137284** | `WindowsServer2022/windows10.0-kb5137284-x64-ndp481_….msu` | 2.0.50727.9192 / 4.8.9366.0 |
| **2025** | 26100 | 4.8.1 | **KB5137282** | `WindowsServer2025/windows11.0-kb5137282-x64-ndp481_….msu` | 2.0.50727.9192 / 4.8.9366.0 |

- Server 2016의 3.5 / 4.6.2~4.7.2 수정은 별도 .NET 패치가 아니라 **OS 누적 업데이트(KB5134786)**에 포함되어 있습니다. 4.8을 설치한 2016 서버는 두 개 모두 필요합니다.
- Server 2012 / 2012 R2: MSRC 표에 업데이트가 없습니다(ESU 대상 여부 별도 확인). Searchlight는 취약하다고 보고했으므로 격리·WAF 등 완화 조치가 필요합니다.
- Server 2025 ARM64용(KB5137282 arm64)은 받지 않았습니다. 필요하면 카탈로그에서 받으십시오.

## 내 서버 확인

```powershell
# OS 빌드
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
# .NET 4.x Release 값: 528040 이상 = 4.8, 533320 이상 = 4.8.1, 461808 = 4.7.2
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
```

## 설치

### 자동 (권장)
`patches` 폴더 전체를 서버에 복사한 뒤 관리자 PowerShell에서:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-NemesIISPatch.ps1 -WhatIf     # 설치될 KB만 확인
.\Install-NemesIISPatch.ps1             # 설치 (재부팅은 수동)
.\Install-NemesIISPatch.ps1 -Restart    # 설치 후 자동 재부팅
.\Install-NemesIISPatch.ps1 -UseWusa    # DISM 대신 wusa 사용
```
기본 설치 방식은 DISM입니다(wusa는 Windows Update 사전 검사 때문에 오프라인·WSUS 서버에서 수십 분 멈춘 것처럼 보일 수 있음). 15초마다 진행 상황을 출력하고, `-TimeoutMinutes`(기본 60)를 넘기면 중단하며, 로그는 `patches\logs\`에 남습니다.

### 수동
```cmd
wusa.exe "<파일>.msu" /quiet /norestart
:: 또는
DISM /Online /Add-Package /PackagePath:"<파일>.msu" /NoRestart
```
wusa 종료 코드: `0` 성공, `3010` 성공(재부팅 필요), `2359302` 이미 설치됨, `-2145124329`(0x80240017) 적용 대상 아님.

### 설치 후 검증
```powershell
Get-HotFix -Id KB5137289   # 해당 KB 번호로
(Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion
(Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll" -EA SilentlyContinue).VersionInfo.FileVersion
```
위 표의 수정 빌드 이상이면 적용된 것입니다. **재부팅(최소 iisreset) 전에는 IIS 워커 프로세스가 이전 DLL을 계속 사용**합니다.

## WSUS / SCCM 환경
위 KB 번호를 승인하면 됩니다. WSUS 서버 자체도 IIS 기반이며 공격 대상으로 확인되었으므로 가장 먼저 패치하십시오.
