# TrustBox: 같은 Wi-Fi의 두 노트북으로 실제 전송하기

이 모드는 Alice와 Bob이 **각자 다른 노트북에서 자기 개인키만 보관**하고, 같은 Wi-Fi 안의 저장 서버를 통해 암호화 패키지를 주고받는 수업용 데모입니다. 클라우드 배포나 인터넷 공개는 하지 않습니다.

```text
Alice 노트북                         같은 Wi-Fi의 저장 서버                         Bob 노트북
개인키 보관 ─ 암호화·서명 ──>  암호문 패키지만 저장  ──>  다운로드·검증·복호화 ─ 개인키 보관
```

저장 서버는 평문 파일, AES 키, Alice/Bob의 개인키를 받지 않습니다.

## 1. 준비

저장 서버를 실행할 노트북, Alice 노트북, Bob 노트북에 같은 TrustBox 소스 코드를 준비합니다. 기존 데모의 `.venv`, `profiles`, `data`, `lan_profiles`, `lan_data` 폴더는 복사하지 않습니다.

각 노트북에서 한 번씩 실행합니다.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

저장 서버는 Alice 또는 Bob 노트북 중 한 대에서 같이 실행해도 됩니다. 세 번째 노트북이 필요한 것은 아닙니다.

## 2. 저장 서버 시작

저장 서버를 맡은 노트북에서 PowerShell을 열고 실행합니다.

```powershell
.\run_lan_storage_server.ps1
```

명령이 출력한 Wi-Fi IPv4 주소를 기록합니다. 예를 들어 `192.168.0.20`이 보였다면, 두 클라이언트가 공통으로 사용할 저장 서버 주소는 아래와 같습니다.

```text
http://192.168.0.20:8000
```

Windows 방화벽이 Python 접근을 물으면 **개인 네트워크에서만** 허용합니다. 이 PowerShell 창은 계속 켜 둡니다.

## 3. 각 노트북에서 역할별 개인키 생성

Alice 노트북에서 다음을 실행합니다.

```powershell
.\setup_lan_device.ps1 -Role alice -StorageUrl http://192.168.0.20:8000
.\show_lan_device_info.ps1 -Role alice
```

Bob 노트북에서 다음을 실행합니다.

```powershell
.\setup_lan_device.ps1 -Role bob -StorageUrl http://192.168.0.20:8000
.\show_lan_device_info.ps1 -Role bob
```

각 명령은 `lan_profiles` 아래에 **해당 노트북의 역할 하나만** 생성합니다.

- Alice 개인키: `lan_profiles\alice\private\alice-2026_private.pem`
- Bob 개인키: `lan_profiles\bob\private\bob-2026_private.pem`

개인키 파일은 복사·메신저 전송·공유하면 안 됩니다.

## 4. 공개키만 교환하고 지문 확인

Alice가 Bob에게 전달할 파일은 아래 하나입니다.

```text
lan_profiles\alice\public\alice-2026_public.pem
```

Bob이 Alice에게 전달할 파일은 아래 하나입니다.

```text
lan_profiles\bob\public\bob-2026_public.pem
```

USB, 메신저 파일 전송 등으로 **공개키 PEM만** 서로 전달합니다. 받은 뒤에는 각자 다음을 실행합니다.

```powershell
# Alice 노트북: Bob의 공개키를 등록
.\import_lan_public_key.ps1 -Role alice -PublicKeyPath '받은\bob-2026_public.pem'

# Bob 노트북: Alice의 공개키를 등록
.\import_lan_public_key.ps1 -Role bob -PublicKeyPath '받은\alice-2026_public.pem'
```

등록 명령이 출력한 지문은 상대방이 `show_lan_device_info.ps1`에서 표시한 **내 공개키 지문**과 같아야 합니다. 지문은 대면·전화·영상통화처럼 공개키 파일 전달 경로와 분리된 방법으로 비교합니다.

## 5. Alice와 Bob 클라이언트 실행

Alice 노트북에서 실행합니다.

```powershell
.\run_lan_client.ps1 -Role alice
```

Alice는 자신의 브라우저에서 `http://127.0.0.1:8101`을 엽니다.

Bob 노트북에서 실행합니다.

```powershell
.\run_lan_client.ps1 -Role bob
```

Bob은 자신의 브라우저에서 `http://127.0.0.1:8102`를 엽니다.

Alice가 파일을 전송하면 자신의 노트북에서 AES-GCM 암호화와 RSA-PSS 서명을 수행한 뒤 암호문 패키지만 저장 서버에 올립니다. Bob은 자신의 수신함에서 **다운로드 · 검증 · 복원**을 누릅니다. 복원 파일은 Bob 노트북의 `lan_profiles\bob\downloads`에만 생성됩니다.

## 주소가 바뀐 경우

Wi-Fi를 다시 연결해 서버 IP가 바뀌었다면 각 노트북에서 주소만 갱신합니다.

```powershell
.\set_lan_storage_url.ps1 -Role alice -StorageUrl http://새서버IP:8000
.\set_lan_storage_url.ps1 -Role bob -StorageUrl http://새서버IP:8000
```

## 문제 해결

- Bob 노트북에서 `http://서버IP:8000/health`를 열어 `status: ok`가 보이는지 확인합니다.
- 열리지 않으면 두 기기가 같은 Wi-Fi의 같은 사설망에 있는지, 저장 서버 노트북의 IPv4 주소가 맞는지, Windows 방화벽에서 Python이 **개인 네트워크**에 허용되었는지 확인합니다.
- 클라이언트 포트 `8101`, `8102`는 각 사용자의 로컬 브라우저 전용이므로 Wi-Fi에 공개할 필요가 없습니다. 외부에 열어야 하는 포트는 저장 서버의 `8000` 하나입니다.
- 공개키 등록 오류가 나면 상대방의 공개키 파일을 잘못 선택했거나, 아직 해당 역할을 초기화하지 않은 경우입니다.

## 보안 범위

이 구현은 수업 시연을 위한 사설 Wi-Fi 환경입니다. AES-GCM과 RSA 기반 서명으로 평문 및 변조를 보호하지만, 로그인·권한별 수신함·TLS·삭제/재전송 공격 방어는 포함하지 않습니다. 저장 서버의 암호화 패키지 목록은 데모 편의 기능이므로, 공용 인터넷 서버로 그대로 공개하면 안 됩니다.
