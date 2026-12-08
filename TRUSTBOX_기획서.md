# TrustBox 최종 기획서

> 최종 갱신: 2026-11-22
> 상태: 팀 역할·암호 프로토콜·협업 규칙 확정본

## 1. 서비스 정의와 목표

TrustBox는 파일을 브라우저에서 암호화한 뒤 암호문만 저장하고, 권한을 받은 사용자만 브라우저에서 복호화하는 E2EE 파일 보관·공유 서비스다. 서버·DB·오브젝트 스토리지가 유출되어도 파일 원문, FEK(File Encryption Key), 개인키 평문이 노출되지 않는 Zero-Knowledge 구조를 목표로 한다.

### MVP 범위

- 이메일·비밀번호 기반 가입·로그인과 브라우저 키 초기화
- 단일 파일 및 대용량 청크 암호화 업로드·다운로드
- 사용자별 FEK 전달 방식의 파일 공유·권한 회수
- 해시·서명을 이용한 위변조 검증
- HTTPS 배포와 정상·실패 시나리오 시연

## 2. 최종 아키텍처

| 영역 | 기술 | 역할 |
| --- | --- | --- |
| Frontend | Next.js + TypeScript + Web Crypto API | UI, 브라우저 암복호화, Worker 기반 청크 처리 |
| Backend | FastAPI | 인증·권한 확인, 메타데이터, Presigned URL 발급 |
| Auth / DB | Supabase Auth + PostgreSQL + RLS | 인증, 공개키·권한·암호 메타데이터 저장 |
| Storage | Cloudflare R2(S3 호환) | 암호화된 파일 청크만 저장 |
| Deployment | Vercel + Render 또는 Cloud Run | HTTPS가 적용된 실제 서비스 환경 |

브라우저는 암호문을 Presigned URL로 스토리지에 직접 `PUT`/`GET`한다. 백엔드는 원문·FEK·개인키를 받지 않고 인증, 권한 확인, 메타데이터, 짧은 수명의 URL 발급만 담당한다.

## 3. 암호 프로토콜과 데이터 흐름

1. 브라우저가 파일마다 256비트 FEK와 12바이트 IV를 CSPRNG(`crypto.getRandomValues`)로 생성한다.
2. 파일은 기본 8 MiB 청크 단위로 AES-256-GCM 암호화한다. 동일 FEK에서 IV를 재사용하지 않으며 GCM 태그는 암호문과 함께 저장하거나 분리 메타데이터로 관리한다.
3. 각 암호 청크와 매니페스트를 SHA-256으로 해시하고, 업로더는 매니페스트 해시에 RSA-PSS(SHA-256, `saltLength: 32`) 서명한다.
4. 파일 소유자와 수신자별 RSA-OAEP(SHA-256, 3072비트) 공개키로 FEK를 래핑하여 `file_permissions`에 저장한다.
5. 수신자는 자신의 RSA-OAEP 개인키로 FEK를 복원한 뒤 AES-GCM으로 브라우저에서만 파일을 복호화한다.
6. 다운로드 전 RSA-PSS 서명과 SHA-256 해시를 확인한다. 실패하면 원문을 표시·저장하지 않는다.
7. 개인키 번들은 PBKDF2-HMAC-SHA-256(초기 600,000회, 브라우저 성능 기준 보정)으로 만든 KEK와 AES-256-GCM으로 잠근 뒤 서버에는 암호문만 보관한다.

### 암호 알고리즘 규칙

| 목적 | 알고리즘·파라미터 | 규칙 |
| --- | --- | --- |
| 파일·개인키 번들 암호화 | AES-256-GCM, IV 96비트, 태그 128비트 | 동일 키에서 IV 재사용 금지 |
| 사용자별 FEK 전달 | RSA-OAEP + SHA-256, 3072비트 | 암호화·복호화 전용 키쌍 사용 |
| 업로더 서명 | RSA-PSS + SHA-256, 3072비트, `saltLength: 32` | 서명·검증 전용 키쌍 사용 |
| 개인키 잠금용 KEK | PBKDF2-HMAC-SHA-256, 초기 600,000회 | 로그인 비밀번호와 목적 분리 |
| 무결성·식별 | SHA-256 | 암호 청크·매니페스트 검증 |
| 난수 | `crypto.getRandomValues()` | FEK, IV, salt 생성 |

RSA-OAEP 키와 RSA-PSS 키는 용도가 다르므로 사용자당 두 키쌍을 생성한다. 개인키 평문은 네트워크·DB·R2·로그에 저장하지 않는다.

## 4. 알고리즘별 기여도 분배

공통 암호 모듈은 계약에 맞춰 분리하되 같은 알고리즘을 중복 구현하지 않는다. 각 기능 오너가 자신의 연산·테스트·시연을 책임진다.

| 알고리즘 | 담당과 기여 |
| --- | --- |
| PBKDF2 | PM: 개인키 잠금·해제, 파라미터 보정 및 실패 테스트 |
| AES-256-GCM | PM: 개인키 번들 / A: 파일 청크 암호화 / B: 파일명·메타데이터 / C: 파일 청크 복호화 |
| SHA-256 | A: 업로드 매니페스트 / B: 공유 메타데이터 식별·검증 / C: 다운로드 무결성 검증 |
| RSA-OAEP | B: 수신자별 FEK 래핑·권한 회수 / C: 수신자 FEK 복원 통합 |
| RSA-PSS | A: 업로더 서명 생성 / C: 다운로드 서명 검증 |

팀원 C는 암호 리드로서 모든 암호 관련 PR의 파라미터, IV 정책, 키 용도 분리, 테스트 벡터를 검토한다.

## 5. 4인 역할 분담과 완료 기준

### PM 박형진 — 키 생명주기·플랫폼 통합

**구현 책임**

- 가입 직후 RSA-OAEP/RSA-PSS 키쌍 생성·내보내기·공개키 등록
- PBKDF2 KEK 파생과 AES-GCM 개인키 번들 암복호화
- 세션 복원, 잘못된 비밀번호·변조된 개인키 번들 안전 실패 처리
- 공용 API·암호 포맷 계약, 모노레포, CI/CD, `develop` 통합, E2E·발표
- Vercel·Render·Supabase·R2 실제 운영 환경 설정·배포

**소유 경로**

```text
apps/web/features/auth/
packages/crypto/key-vault/
apps/api/modules/identity/
docs/  infra/  .github/  tests/e2e/
```

**완료 기준**: 새 세션 또는 다른 기기에서 올바른 비밀번호로 키를 복원하고, 틀린 비밀번호·변조된 번들을 거부한다. 실제 운영 비밀값은 PM만 관리한다.

### 팀원 A — 안전한 업로드·프론트 리드

**구현 책임**

- 파일 선택, 진행률, 재시도, 오류 처리 UX
- Worker 기반 8 MiB 청크 처리
- AES-GCM 파일 암호화, SHA-256 매니페스트, RSA-PSS 서명 생성
- 업로드 세션과 Presigned PUT 연동
- 공용 UI, 접근성, 반응형, 상태 표시 검토

**소유 경로**

```text
apps/web/features/upload/
packages/crypto/file-encrypt/
apps/api/modules/uploads/
tests/upload/
```

**완료 기준**: 원문이 브라우저 외부로 전송되지 않고 암호문만 업로드된다. 대용량 파일에서도 UI가 멈추지 않으며 서명·해시·IV·객체 키가 메타데이터에 기록된다.

### 팀원 B — 안전한 공유·서버/DB 리드

**구현 책임**

- 수신자 검색, 권한 부여·회수 UX
- 수신자 공개키 검증과 사용자별 RSA-OAEP FEK 래핑
- AES-GCM 암호화 파일명·메타데이터
- `file_permissions`, RLS, 공유 API 구현
- FastAPI 모듈, PostgreSQL migration, RLS, API 오류 규약 검토

**소유 경로**

```text
apps/web/features/share/
packages/crypto/key-wrap/
apps/api/modules/shares/
supabase/migrations/*share*
supabase/policies/*permission*
tests/share/
```

**완료 기준**: 권한 사용자마다 별도의 `encrypted_fek`가 저장되고, 권한 회수 후 새 Presigned GET 발급과 메타데이터 조회가 거부된다.

### 팀원 C — 검증된 다운로드·암호 리드

**구현 책임**

- 다운로드 화면과 스트리밍 복호화
- RSA-OAEP FEK 복원 통합
- AES-GCM 청크 복호화, SHA-256 재계산, RSA-PSS 서명 검증
- 인증 실패·해시 불일치·GCM 태그 실패 시 안전한 중단
- 모든 암호 관련 PR의 보안 검토

**소유 경로**

```text
apps/web/features/download/
packages/crypto/file-verify/
apps/api/modules/downloads/
tests/download/
```

**완료 기준**: 권한 없는 사용자는 URL·메타데이터·암호문 접근이 모두 실패하고, 파일·서명·해시 중 하나라도 변조되면 원문 다운로드가 생성되지 않는다.

## 6. 데이터 모델과 최소 저장 원칙

| 테이블 | 핵심 컬럼 |
| --- | --- |
| `users` | `id`, `email`, `public_encryption_key`, `public_signing_key`, `encrypted_private_key_bundle`, `kdf_salt`, `kdf_iv` |
| `files` | `id`, `owner_id`, `encrypted_filename`, `object_key`, `chunk_manifest`, `file_iv/metadata`, `signature`, `signer_key_id` |
| `file_permissions` | `id`, `file_id`, `user_id`, `encrypted_fek`, `granted_at`, `revoked_at` |

서버는 FEK, 개인키, 파일 원문, 사용자 비밀번호를 저장하거나 로그에 남기지 않는다.

## 7. 계정·비밀값 운영

- Supabase·R2 운영 계정은 PM이 생성·관리한다.
- `SUPABASE_SERVICE_ROLE_KEY`, R2 Access Key/Secret, 배포 토큰은 PM과 배포 환경에만 저장한다.
- 프론트엔드에는 공개 가능한 Supabase URL·anon key 외 비밀값을 넣지 않는다.
- 저장소에는 `.env.example`만 커밋한다.
- 팀원은 mock storage 또는 로컬 테스트로 개발하고, 실제 버킷·운영 DB 반영은 PR 승인 후 PM이 수행한다.

계정 소유는 운영 책임이며 개발 기여도와 별개다.

## 8. 저장소 구조와 충돌 방지

```text
trustbox/
├─ apps/
│  ├─ web/features/auth|upload|share|download/
│  └─ api/modules/identity|uploads|shares|downloads/
├─ packages/crypto/key-vault|file-encrypt|key-wrap|file-verify/
├─ supabase/migrations/
├─ supabase/policies/
├─ tests/upload|share|download|e2e/
├─ docs/
├─ infra/
└─ .github/
```

- `supabase/migrations/`은 기능명을 포함한 순서 파일로 분리한다.
- 공용 접점(`packages/contracts/`, FastAPI router 등록, 루트 설정, `.env.example`, `docs/contract`, 인프라, CI)은 PM이 조립한다.
- 공용 계약 변경은 구현 PR보다 먼저 계약 PR로 제안하고 각 기능 소유자의 승인을 받는다.

## 9. GitHub PR·리뷰 규칙

1. `main`은 배포 가능한 상태, `develop`은 통합 개발 상태로 유지한다.
2. 작업 브랜치는 `feat/key-vault`, `feat/upload-encryption`, `feat/file-share`, `feat/download-verify`처럼 기능을 표시한다.
3. 하나의 PR은 하나의 독립 기능만 포함하고, 목적·변경 경로·테스트 결과·API/DB/암호 포맷 영향·환경 변수 변경을 기록한다.
4. 작성자는 병합 전 최신 `develop`을 rebase 또는 merge해 충돌을 해결한다. 타인 소유 디렉터리 변경은 해당 소유자를 reviewer로 지정한다.
5. 최소 1명의 팀원 리뷰와 PM 승인 후 `develop`에 squash merge한다.
6. 암호 관련 PR은 **C + PM**, DB/RLS/API PR은 **B + PM** 검토가 필수다.
7. `main`에는 PM이 검증한 `develop`만 병합하며 직접 push는 금지한다.

## 10. 구현 순서와 발표 증빙

1. PM: 모노레포, 계약 문서, CI, 키 생명주기와 인증 골격을 만든다.
2. A: 암호화 Worker와 업로드 흐름, B: 공유/RLS/FEK 래핑, C: 복호화·서명 검증을 계약 기반으로 병렬 구현한다.
3. PM이 가입 → 키 잠금 해제 → 업로드 → 공유 → 검증된 다운로드를 `develop`에서 통합한다.
4. 전원은 정상 공유, 권한 없는 접근, 잘못된 비밀번호, 변조된 청크·서명, 대용량 파일, 재시도 실패를 테스트한다.
5. PM이 HTTPS 환경과 실제 Supabase/R2 배포를 연결하고 발표용 계정을 준비한다.

각 팀원은 자신의 기능 PR, 암호 단위·통합 테스트, 정상 시연 1개와 실패 시연 1개를 기여 증빙으로 제시한다.

## 11. 최종 보안 확인 목록

- [ ] FEK와 개인키 평문이 네트워크·DB·객체 스토리지·로그에 없는가?
- [ ] AES-GCM에서 동일 FEK와 IV 조합이 반복되지 않는가?
- [ ] OAEP 키와 PSS 키가 용도별로 분리되는가?
- [ ] 모든 다운로드 전에 권한·RSA-PSS 서명·SHA-256 해시·GCM 태그 검증이 이뤄지는가?
- [ ] Presigned URL은 짧은 만료 시간과 필요한 HTTP method·객체 키에만 제한되는가?
- [ ] HTTPS에서만 Web Crypto 기능을 사용하고 비밀값이 프론트 번들에 포함되지 않는가?
