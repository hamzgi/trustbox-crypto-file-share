# TrustBox Agent Guide

이 저장소에서 작업하는 사람과 에이전트는 아래 규칙을 반드시 따른다. 상세 기획의 기준 문서는 `TRUSTBOX_기획서.md`이며, API·암호 포맷 변경 전에는 `docs/`의 계약 문서를 먼저 갱신한다.

## 1. 작업 원칙

- 한 PR에는 하나의 독립된 기능만 포함한다.
- `main`은 배포 가능한 상태, `develop`은 통합 상태다. `main` 직접 push는 금지한다.
- 작업은 `feat/key-vault`, `feat/upload-encryption`, `feat/file-share`, `feat/download-verify`처럼 기능을 드러내는 브랜치에서 시작한다.
- 타인 소유 경로 수정이 필요하면 구현 전에 해당 소유자를 reviewer로 지정하고 계약 PR을 먼저 제안한다.
- 실제 Supabase·R2·배포 비밀값을 요청하거나 코드·로그에 남기지 않는다.

## 2. 코드 소유권

| 담당 | 주 소유 경로 | 기능 |
| --- | --- | --- |
| PM 박형진 | `apps/web/features/auth/`, `packages/crypto/key-vault/`, `apps/api/modules/identity/`, `docs/`, `infra/`, `.github/`, `tests/e2e/` | 키 생명주기, 공용 계약, CI/CD, 통합·배포 |
| 팀원 A | `apps/web/features/upload/`, `packages/crypto/file-encrypt/`, `apps/api/modules/uploads/`, `tests/upload/` | 안전한 업로드, Worker, 암호화·서명, 업로드 UX |
| 팀원 B | `apps/web/features/share/`, `packages/crypto/key-wrap/`, `apps/api/modules/shares/`, `supabase/migrations/*share*`, `supabase/policies/*permission*`, `tests/share/` | 안전한 공유, FEK 래핑, RLS·공유 API |
| 팀원 C | `apps/web/features/download/`, `packages/crypto/file-verify/`, `apps/api/modules/downloads/`, `tests/download/` | 검증된 다운로드, 복호화, 서명·해시 검증 |

PM만 공용 접점인 `packages/contracts/`, FastAPI router 등록, 루트 설정, `.env.example`, CI, 배포 인프라를 조립한다.

## 3. 암호화 불변 조건

- AES-256-GCM은 파일 청크와 개인키 번들에 사용한다. **같은 키에서 IV를 절대 재사용하지 않는다.**
- 파일마다 새 256비트 FEK를 CSPRNG로 만들고, 기본 청크 크기는 8 MiB다.
- RSA-OAEP(SHA-256, 3072비트)는 FEK 래핑·복원 전용이다.
- RSA-PSS(SHA-256, 3072비트, `saltLength: 32`)는 서명·검증 전용이다.
- OAEP 키와 PSS 키는 별도 키쌍으로 생성한다.
- PBKDF2-HMAC-SHA-256은 개인키 번들용 KEK만 파생한다. 초기 반복 횟수는 600,000회이며 성능 측정 후 계약으로 보정한다.
- 다운로드 전 권한·RSA-PSS 서명·SHA-256·GCM 태그 검증이 모두 성공해야 원문을 생성한다.
- FEK, 개인키 평문, 파일 원문, 비밀번호, Presigned URL query string을 로그에 남기지 않는다.

## 4. 계약과 데이터 변경

- API 요청·응답은 `docs/api-contract.md`와 `packages/contracts/`에서 먼저 합의한다.
- 암호화 메타데이터·바이너리 포맷은 `docs/crypto-contract.md`에서 먼저 합의한다.
- DB migration은 기능명을 포함한 순서 파일로 분리한다. migration·RLS 변경은 B와 PM 리뷰가 필요하다.
- 암호 파라미터·키 용도·IV 규칙 변경은 C와 PM 리뷰가 필요하다.

## 5. PR 체크리스트

- [ ] 최신 `develop`을 반영하고 충돌을 해결했는가?
- [ ] 변경 이유, 소유 경로, 테스트 결과, API/DB/암호 포맷 영향, 환경 변수 변경을 PR에 적었는가?
- [ ] 비밀값이나 실제 계정 식별자를 커밋하지 않았는가?
- [ ] 암호 관련 PR은 C + PM, DB/RLS/API PR은 B + PM 검토를 받았는가?
- [ ] 최소 1명 팀원 리뷰와 PM 승인을 받았는가?

## 6. GitHub CLI 본문 형식

- PR·Issue 본문은 GitHub-Flavored Markdown으로 작성하고 생성 직후 렌더링을 확인한다.
- PowerShell에서 `gh pr create --body "...\n..."`처럼 `\n`을 넣지 않는다. PowerShell은 이를 줄바꿈이 아닌 문자 그대로 전달한다.
- PowerShell에서는 here-string 또는 `--body-file`을 사용한다. 예시는 다음과 같다.

```powershell
$trustboxPrBody = @'
## 목적

- 실제 Markdown 목록
'@
gh pr create --base develop --title "feat: 제목" --body $trustboxPrBody
```
