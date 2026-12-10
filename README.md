# security_ms_aspnet

2026년 12월(2026-12-08 Patch Tuesday) Microsoft ASP.NET 보안 취약점 정리와 조치 자료.

- [aspnet-security-2026-12.html](aspnet-security-2026-12.html): 취약점 정리, 조치 대상 식별, 조치 방법, 침해 점검 (CVE-2026-142748 NemesIIS, ASP.NET Core .NET 10/11)
- [patches.html](patches.html): Windows Server 버전별 패치 파일 정리 및 설치 가이드
- [patches/](patches/): Windows Server 2016/2019/2022/2025 x64 패치 파일(.msu), 자동 설치 스크립트 `Install-NemesIISPatch.ps1`
  - Server 2016 OS 누적 업데이트 KB5134786(1.6GB)은 [Release 2026-12](https://github.com/hiwattc/security_ms_aspnet/releases/tag/2026-12)에 첨부
