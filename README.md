# TrustBox Workspace

TrustBox Workspace는 초대 기반 단일 조직의 사내 파일 공유 앱입니다. 관리자가 초대 링크를 만들고, 구성원은 파일을 올려 동료별 다운로드 권한을 관리할 수 있습니다. 저장 파일은 서버에서 AES-256-GCM으로 암호화하고, 서버는 접근 권한 확인 후 다운로드를 위해 복호화합니다.

- 회사 이메일 초대, 관리자와 멤버 권한, 계정 비활성화
- 개인 또는 선택한 동료와 파일 공유 및 권한 회수
- 비밀번호 해시, 세션·CSRF 보호, 로그인 시도 제한
- 관리자용 최근 감사 기록

개발 실행과 배포 전제는 [README_SAAS.md](README_SAAS.md)를 보세요. 현재 릴리스는 SQLite와 로컬 파일 볼륨을 쓰는 단일 인스턴스 파일 공유 파일럿입니다. 회사 SSO·MFA·KMS·관리형 클라우드 저장소와 중앙 감사 보존은 아직 연결하지 않았습니다.

이 저장소에는 별도의 Alice/Bob 암호학 수업 데모도 남아 있습니다. 그 실행 방법은 아래 [암호학 데모](#암호학-데모)와 [LAN 데모 안내](README_LAN.md)를 참고하세요.

## 암호학 데모

같은 Wi-Fi의 서로 다른 두 노트북에서 실제로 암호화 파일을 전송하는 방법은 [README_LAN.md](README_LAN.md)를 참고하세요.

AES-256-GCM, RSA-OAEP, RSA-PSS를 실제 한 흐름으로 보여 주는 암호학 팀 프로젝트 데모입니다.

## 구현 범위

- Alice 로컬 클라이언트에서 AES-256-GCM 파일 암호화
- Bob 공개키로 AES 파일 키 RSA-OAEP(SHA-256) 포장
- canonical manifest에 Alice RSA-PSS(SHA-256) 전자서명
- 암호문 저장 서버에는 암호문·포장 키·공개 manifest·서명만 저장
- Bob 로컬 클라이언트에서 서명 → ID/수신자/알고리즘 → 해시 → 키 해제 → GCM 복호화 순서 검증
- 실제 공격 시연: 암호문 1 byte 변조, manifest 변조, AES-GCM `InvalidTag` 원리 실험

> 이 프로젝트는 수업 데모입니다. 개인키는 로컬 프로필에 평문 PEM으로 생성되며, 실서비스 키 보관·인증서 운영·가용성·재전송 공격 방어는 범위에 포함하지 않습니다.

## 구조

```text
Alice Local Web UI (:8101) ─┐
                            ├─ Opaque Storage Server (:8000)
Bob Local Web UI   (:8102) ─┘
```

Alice와 Bob은 같은 코드베이스를 서로 다른 프로필로 실행합니다. 개인키와 다운로드 폴더만 `profiles/alice`, `profiles/bob`으로 분리됩니다.

## 빠른 실행 - Windows PowerShell

프로젝트 루트에서 다음을 한 번 실행합니다.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m trustbox.bootstrap
```

이후 세 프로세스를 자동으로 열려면 다음을 실행합니다.

```powershell
.\run_demo.ps1
```

수동 실행도 가능합니다.

```powershell
.\.venv\Scripts\python.exe -m trustbox.storage_server --port 8000
.\.venv\Scripts\python.exe -m trustbox.client_app --profile alice --port 8101
.\.venv\Scripts\python.exe -m trustbox.client_app --profile bob --port 8102
```

브라우저에서 다음 주소를 엽니다.

- Alice: `http://127.0.0.1:8101`
- Bob: `http://127.0.0.1:8102`

## 발표 시연 순서

1. Alice 화면에서 `profiles/alice/sample_files/trustbox-demo.txt`를 선택하고 공유한다.
2. 표시된 `object ID`를 복사한다.
3. Bob 화면에 ID를 붙여 넣고 **서명 검증 · 복호화**를 누른다.
4. Bob 화면에서 **암호문 1 byte 변조**를 눌러 서명된 암호문 해시 불일치를 확인한다.
5. **manifest 수신자 변조**를 눌러 Alice 전자서명 검증 실패를 확인한다.
6. **GCM InvalidTag 실험**을 눌러, 해시 사전 검사를 생략한 원리 실험에서도 AES-GCM 인증 태그가 변조를 탐지하는 것을 확인한다.

## 검증 명령

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## 신뢰 모델

| Alice 로컬 클라이언트 | 저장 서버 | Bob 로컬 클라이언트 |
| --- | --- | --- |
| Alice 개인키, 평문 파일, AES 암호화, RSA 서명 | 암호문 패키지 저장 | Bob 개인키, Alice 신뢰 공개키, 서명 검증, 복호화 |
| Bob 공개키로 AES 키 포장 | 평문·AES 키·개인키 미보관 | 성공한 경우에만 평문 저장 |

저장 서버는 공개 manifest metadata를 볼 수 있습니다. 다만 파일 내용, AES 키, Alice/Bob 개인키를 알 수 없고, Bob의 검증을 통과하도록 패키지를 임의로 바꿀 수 없습니다.
