# TrustBox 브랜치·PR 운영 전략

이 문서는 네 명이 충돌을 줄이고 각자 기여를 명확히 남기기 위한 GitHub 작업 흐름이다. 세부 코드 소유권과 암호화 규칙은 [AGENTS.md](../AGENTS.md)를 따른다.

## 1. 브랜치 구조

```text
main        배포·발표 가능한 안정 버전
  ↑
develop     기능을 통합하고 E2E 테스트하는 개발 버전
  ↑
feat/*      팀원별 독립 기능 개발 브랜치
```

- `main`: PM이 검증한 `develop`만 병합한다. 직접 push하지 않는다.
- `develop`: 완료된 기능 PR을 squash merge하여 통합한다.
- `feat/*`: 최신 `develop`에서 만들고, 하나의 독립 기능만 담는다.
- 문서 전용 변경은 `docs/*` 브랜치를 사용한다.

`dev` 브랜치를 별도로 만들지 않는다. 프로젝트의 통합 브랜치 이름은 **`develop`**으로 통일한다.

## 2. 기능별 권장 브랜치

| 담당 | 권장 브랜치 | PR 대상 | 핵심 소유 영역 |
| --- | --- | --- | --- |
| PM 박형진 | `feat/key-vault` | `develop` | 키 생명주기, 공용 계약, CI/CD, 통합 |
| 팀원 A | `feat/upload-encryption` | `develop` | 안전한 업로드·암호화·서명 |
| 팀원 B | `feat/file-share` | `develop` | 공유, FEK 래핑, RLS·권한 |
| 팀원 C | `feat/download-verify` | `develop` | 검증된 다운로드·복호화 |

작업을 더 잘게 나누어야 하면 `feat/upload-worker`, `feat/share-permissions`처럼 같은 소유 영역 안에서 분리한다.

## 3. 작업 시작 절차

새 기능은 항상 최신 `develop`에서 시작한다.

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feat/upload-encryption
```

작업 중에는 자신의 소유 폴더를 우선 수정한다. 공용 타입, API 요청·응답, DB 컬럼, 암호 포맷을 바꿔야 한다면 구현 전에 계약 문서를 수정하는 PR 또는 이슈를 먼저 제안한다.

## 4. PR 생성과 리뷰

기능이 완료되면 `feat/* → develop` PR을 생성한다. PR에는 다음을 적는다.

1. 목적과 사용자 흐름
2. 변경한 소유 경로
3. 단위 테스트·수동 검증 결과
4. API·DB·암호 포맷·환경 변수 영향 여부
5. 남은 통합 작업 또는 위험 요소

PowerShell에서 GitHub CLI를 쓸 때는 `--body "...\n..."`처럼 작성하지 않는다. `\n`이 줄바꿈으로 변환되지 않고 본문에 그대로 표시된다. 실제 Markdown 줄바꿈을 유지하려면 here-string 또는 `--body-file`을 사용한다.

병합 조건은 다음과 같다.

- 최소 1명의 팀원 리뷰와 PM 승인이 필요하다.
- 암호 관련 PR은 **팀원 C + PM**이 검토한다.
- DB/RLS/API PR은 **팀원 B + PM**이 검토한다.
- 작성자가 병합 전 최신 `develop`을 rebase 또는 merge하고 충돌을 해결한다.
- `develop`에는 squash merge한다.

## 5. 통합과 릴리스

기능 PR이 `develop`에 병합되면 PM이 아래 수직 흐름을 통합 테스트한다.

```text
가입 → 키 생성·잠금 해제 → 암호화 업로드 → 공유 → 검증된 다운로드
```

다음 시나리오가 통과하면 PM은 `develop → main` PR을 생성한다.

- 권한 사용자 정상 공유·복호화
- 권한 없는 사용자의 메타데이터·다운로드 거부
- 잘못된 비밀번호, 변조된 청크·서명·GCM 태그의 안전한 실패
- 대용량 청크 업로드·재시도
- HTTPS 배포 환경에서의 Web Crypto 동작

`main` 병합은 배포·발표 가능한 시점에만 수행한다.

## 6. 충돌이 발생했을 때

1. 충돌을 만든 PR 작성자가 우선 해결한다.
2. 타인 소유 경로에서 충돌하면 해당 소유자를 reviewer로 추가하고 합의한다.
3. 공용 계약 충돌은 코드를 임의로 맞추지 말고 `docs/api-contract.md`, `docs/crypto-contract.md`, `packages/contracts/`를 기준으로 결정한다.
4. 해결이 어려우면 해당 PR을 작게 분리하고 PM이 통합 순서를 조정한다.

이 흐름을 지키면 기능별 기여는 명확해지고, 실제 통합 책임은 PM에게 남는다.
