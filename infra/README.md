# Infrastructure

- Frontend: Vercel
- API: Vercel FastAPI 함수 (수업용 MVP)
- Auth/DB: Supabase
- Storage: Cloudflare R2(S3 호환)

실제 배포 설정과 비밀값은 PM이 관리한다. 인프라 코드는 운영 계정·토큰·버킷 식별자를 포함해서는 안 된다.

## 수업용 배포

Vercel 프로젝트 두 개를 같은 저장소에 연결한다. 웹의 Root Directory는 `apps/web`, API의 Root Directory는 `apps/api`다. `apps/api/main.py`는 기존 FastAPI 앱을 노출하며 `requirements.txt`는 함수 런타임 의존성이다. 파일 원문과 개인키는 브라우저에서 처리하고, 청크는 API를 거치지 않고 R2에 암호문으로 업로드한다.

API에만 Supabase 서비스 역할 키와 R2 서버 키를 설정한다. 웹에는 Supabase 공개 키·URL, API URL, R2 공개 엔드포인트 원점만 `NEXT_PUBLIC_` 변수로 설정한다. API CORS와 R2 버킷 CORS의 허용 원점은 실제 웹 URL과 일치해야 한다. 인증·스토리지 설정이 준비되지 않은 배포를 정상 서비스라고 안내하지 않는다.

기존 `CORS_ORIGINS`를 변경하지 않고 추가 웹 주소를 허용하려면 API 환경 변수 `EXTRA_CORS_ORIGINS`에 JSON 배열을 설정한다. 두 목록이 함께 적용되며 설정 후 API를 재배포한다. R2 CORS와 Supabase 인증 리디렉션에도 각각 해당 주소를 추가해야 한다.
