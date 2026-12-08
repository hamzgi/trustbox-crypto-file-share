# TrustBox

브라우저에서 파일을 암호화하고, 권한 사용자만 복호화하는 E2EE 파일 보관·공유 서비스입니다.

## 핵심 원칙

- 원문, FEK, 개인키 평문은 서버·DB·R2·로그에 저장하지 않습니다.
- 파일은 AES-256-GCM으로 청크 암호화하고, 수신자별 RSA-OAEP로 FEK를 전달합니다.
- 업로더는 RSA-PSS로 매니페스트에 서명하며, 다운로드 전 SHA-256·서명·GCM 태그를 검증합니다.
- 실제 비밀값은 PM의 배포 환경에만 두고 저장소에는 `.env.example`만 커밋합니다.

## 구조

```text
apps/web/                    Next.js 사용자 화면
apps/api/                    FastAPI 인증·권한·URL 발급 API
packages/contracts/          API·암호 포맷 공용 타입
packages/crypto/key-vault/   PM: 키 생명주기
packages/crypto/file-encrypt/ A: 파일 암호화·서명
packages/crypto/key-wrap/    B: FEK 공유·래핑
packages/crypto/file-verify/ C: 복호화·무결성 검증
supabase/                    migration·RLS 정책
docs/                        아키텍처·계약 문서
infra/                       배포 인프라 문서
tests/                       기능별·E2E 테스트
```

## 시작 전 확인

1. [TRUSTBOX_기획서.md](./TRUSTBOX_기획서.md)와 `docs/`의 계약 문서를 읽습니다.
2. `.env.example`을 참고해 개인 로컬 환경을 구성합니다. 실제 운영 비밀값은 넣지 않습니다.
3. 작업 전 [AGENTS.md](./AGENTS.md)의 코드 소유권·암호화 규칙을 따릅니다.
4. 모든 구현은 기능 브랜치에서 PR로 올립니다. `main` 직접 push는 금지합니다.
5. [브랜치·PR 운영 전략](./docs/branch-strategy.md)의 `feat/* → develop → main` 흐름을 따릅니다.

## 초기 검증 명령

```powershell
python -m compileall apps/api/app
```

프론트엔드 의존성 설치와 실행 명령은 Next.js 앱 구현이 시작되는 PR에서 확정합니다.
