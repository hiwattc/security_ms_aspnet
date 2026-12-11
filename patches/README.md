# 2026-12 ASP.NET/IIS 긴급 패치: Windows Server 버전별 정리 (x64)

- CVE-2026-142748 (NemesIIS, .NET Framework) — 2026-12-08
- CVE-2026-105519 (IIS, 비정기 OOB) — 2026-12-10 → [아래](#추가-2026-12-10-iis-비정기oob-패치--cve-2026-105519)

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

## [추가] 2026-12-10 IIS 비정기(OOB) 패치 — CVE-2026-105519

- **내용:** IIS 경로 동등성 처리 오류(Improper resolution of path equivalence)로 인한 원격 코드 실행. CVSS 3.1 **8.1**. MSRC 기준 **공개됨 + 실제 악용 확인**.
- **악용 조건:** 앱이 **ASP.NET Forms 인증**을 쓰고, 보호 경로에 설정 기반 접근 제한(web.config `<authorization>` 등)을 둔 경우. 공격 결과는 설정에 따라 접근 제한 우회, 정보 노출, DoS, 최악의 경우 원격 코드 실행.
- **NemesIIS(.NET Framework) 패치로는 해결되지 않습니다.** 두 가지 모두 설치해야 합니다.
- OOB 패치는 **OS 누적 업데이트**라 12/8 Patch Tuesday OS 수정도 포함합니다. 아직 12/8 OS 업데이트를 안 했다면 OOB 하나로 둘 다 적용되고 재부팅은 한 번이면 됩니다. **.NET Framework 패치(위 표)는 별도**입니다.
- **재부팅이 끝나야 보호됩니다.**

| Windows Server | KB | 수정 OS 빌드 | 파일 위치 |
|---|---|---|---|
| 2016 | **KB5143581** | 10.0.14393.9784 | `WindowsServer2016/IIS-OOB-20261210/` (1.7GB, Release) — 12/8 KB5134786을 대체 |
| 2019 | **KB5143582** | 10.0.17763.9625 | `WindowsServer2019/IIS-OOB-20261210/` (0.9GB, Release) |
| 2022 | **KB5143584** | 10.0.20348.6019 | `WindowsServer2022/IIS-OOB-20261210/` (0.6GB, Release) |
| 2025 | **KB5143580** (+ 선행 체크포인트 **KB5043080**) | 10.0.26100.34034 | `WindowsServer2025/IIS-OOB-20261210/` (KB5143580 2.1GB + KB5043080 0.5GB, Release) |
| 2025 (Hotpatch 등록 서버) | KB5143588 | 10.0.26100.33922 | Windows Update/Azure Update Manager로만 배포 |

Server Core 설치도 같은 KB입니다. OOB 파일은 모두 100MB를 넘어 저장소 대신 [GitHub Release 2026-12-10-iis-oob](https://github.com/hiwattc/security_ms_aspnet/releases/tag/2026-12-10-iis-oob)에 첨부합니다. 받아서 표의 폴더에 두십시오.

설치 확인:
```powershell
Get-HotFix -Id KB5143582     # 해당 KB
[Environment]::OSVersion.Version; (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR   # 빌드.UBR 이 위 수정 빌드 이상
```

`Install-NemesIISPatch.ps1`은 기본적으로 **OOB → .NET Framework** 순서로 둘 다 설치합니다(OOB를 빼려면 `-SkipIisOob`). 2016은 OOB가 KB5134786을 대체하므로 KB5134786은 건너뜁니다.

### 12/8 조치를 아직 안 한 서버는?
12/10 OOB는 OS 누적 업데이트라 **12/8 OS 수정은 포함**하지만, **NemesIIS(.NET Framework) 패치는 포함하지 않습니다.** 그래서 **OOB + 12/8 .NET Framework 패치 두 가지**를 설치합니다(12/8 OS 누적 업데이트는 불필요).

| Server | .NET | ① OOB (먼저) | ② .NET (다음) |
|---|---|---|---|
| 2016 | 4.6.2~4.7.2 | KB5143581 | — (①에 포함) |
| 2016 | 4.8 | KB5143581 | KB5137295 |
| 2019 | 4.7.2 / 4.8 | KB5143582 | KB5137290 / KB5137289 |
| 2022 | 4.8 / 4.8.1 | KB5143584 | KB5137287 / KB5137284 |
| 2025 | 4.8.1 | (KB5043080) → KB5143580 | KB5137282 |

재부팅은 마지막에 한 번 하면 됩니다. 12/8 조치를 끝낸 서버는 ① OOB만 추가로 설치하면 됩니다.

### Windows 버전별 업데이트 구조 (롤업 여부)
- **A. Server 2016 / Win10 1607:** .NET 3.5·4.6.2~4.7.2 수정이 **OS 롤업에 포함**됩니다. KB5143581(12/10)이 KB5134786(12/8)을 대체하고 NemesIIS 수정도 포함합니다. .NET 4.8만 별도(KB5137295)입니다.
- **B. Server 2025 / Win11 24H2+:** OS는 **체크포인트(KB5043080) + 누적(KB5143580)** 2개 msu 구조입니다. **.NET은 포함되지 않으므로** KB5137282를 따로 설치합니다. KB5137282는 Win11 24H2/25H2와 같은 KB 번호를 씁니다.
- **C. Server 2019 / 2022, Win10 1809/21H2/22H2:** OS와 .NET이 **완전히 별도 KB**입니다.

| Windows | ① 12/10 OOB | ② .NET (12/8) |
|---|---|---|
| Server 2016 / Win10 1607 | KB5143581 | 4.6.2~4.7.2: ①에 포함 / 4.8: KB5137295 |
| Server 2019 / Win10 1809 | KB5143582 | KB5137290 (4.7.2) / KB5137289 (4.8) |
| Server 2022 | KB5143584 | KB5137287 (4.8) / KB5137284 (4.8.1) |
| Server 2025 | (KB5043080) → KB5143580, Hotpatch KB5143588 | KB5137282 |
| Win10 21H2/22H2 | KB5143583 | KB5137288 (4.8) / KB5137285 (4.8.1) |
| Win11 24H2/25H2 | KB5143579, Hotpatch KB5143587 | KB5137282 |
| Win11 26H2 | KB5143579, Hotpatch KB5143587 | KB5137299 |
| Win11 26H1 | KB5143578 | KB5138063 (3.5) / KB5137297 (4.8.1) |

클라이언트용 파일은 이 저장소에 없습니다(Update Catalog에서 KB로 검색).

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
