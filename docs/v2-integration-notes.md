# v2 통합 검증 안내

이 브랜치는 계약 #12, 암호 구현 #14, 백엔드 #15와 인증·업로드의 기존 작업을 조합한 검증용 기준이다. 각 변경의 리뷰와 실제 환경 적용을 대신하지 않는다. 이 브랜치만으로 서비스가 배포되거나 Supabase가 변경되지는 않는다.

## 로컬 실행 준비

1. Node 24, pnpm 10, Python 3.12 이상을 준비한다. 저장소 루트에서 `pnpm install --frozen-lockfile`, API 의존성은 `python -m pip install -e 'apps/api[test]'`로 설치한다.
2. API의 실제 설정은 저장소 루트 `.env`, 웹의 공개 설정은 `apps/web/.env.local`에 각각 직접 작성한다. 예시는 `.env.example`을 참고한다. 파일은 Git에 올리지 않으며 비밀값을 채팅이나 로그에 붙이지 않는다.
3. 웹의 `NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`와 `NEXT_PUBLIC_R2_ORIGIN`을 설정한다. 마지막 값은 API가 발급하는 R2 서명 URL의 **HTTPS origin**만 넣는다. 쿼리 문자열이나 비밀키는 넣지 않는다. 서비스 역할 키와 R2 비밀키는 서버에서만 사용한다. 서버의 `SUPABASE_SERVICE_ROLE_KEY`에는 신규 secret 키 또는 기존 service_role JWT를 넣는다. 신규 키의 실제 프로젝트 동작은 별도 검증이 필요하다.
4. API `CORS_ORIGINS` 및 R2 버킷 CORS는 실제 웹 origin과 일치해야 한다. R2에는 PUT, GET과 `content-type` 헤더를 허용해야 한다.
5. Supabase에는 백엔드 의존 마이그레이션이 필요하다. v2의 빈 파일 마이그레이션과 키링 권한 변경은 각각 검토·승인·적용 여부를 결정하고, 적용 전 기존 데이터와 환경을 확인한다. 이 문서는 실제 DB 변경을 실행하지 않는다.
6. 루트에서 `python -m uvicorn app.main:app --app-dir apps/api --host 127.0.0.1 --port 8000` 및 별도 터미널에서 `pnpm --filter @trustbox/web dev`를 실행한다. 로컬 개발은 `http://localhost:3000`을 사용한다. 서로 다른 기기에서 사용하려면 각 기기의 브라우저가 접근 가능한 HTTPS 서비스 주소가 별도로 필요하다.

로컬 테스트에서만 웹 페이지와 Supabase가 모두 `localhost` 또는 `127.0.0.1`인 경우 Supabase의 HTTP 주소를 허용한다. 페이지나 Supabase 중 하나라도 원격 호스트이면 Supabase는 HTTPS여야 한다. 이 예외는 저장소에 적용되지 않으며 R2 서명 URL은 계속 HTTPS여야 한다.

## 두 사용자 확인 절차

1. 각 사용자가 가입·로그인하고 최초 한 번 개인키를 생성한다. 기존 계정은 새 키를 만들지 않고 기존 키를 잠금 해제한다. 이메일 확인 설정에 따라 로그인 전 인증이 필요할 수 있다.
2. 두 사용자는 별도 신뢰 가능한 연락 수단으로 사용자 ID와 각 공개키 지문을 확인한다. 지문은 공개값이지만 개인키·잠금 암호·토큰은 공유하지 않는다.
3. Alice가 파일을 암호화해 업로드한 후 Bob의 사용자 ID와 **암호화 공개키 지문**을 입력해 공유한다.
4. Bob이 파일을 선택하고 Alice의 사용자 ID와 **서명 공개키 지문**을 입력해 검증 후 다운로드한다. 브라우저 다운로드 동작은 사용자 설정에 따른다.
5. 잘못된 지문과 암호문 변조는 실패해야 한다. 아직 실제 호스팅 두 계정으로 이 절차를 완료했다는 의미는 아니다.

## 자동 검증

```powershell
npm ci --prefix tests/db
$tests = @(Get-ChildItem tests -Recurse -Filter '*.test.mjs' | ForEach-Object FullName)
node --experimental-strip-types --test @tests
python -m pytest tests/backend -q
pnpm --filter @trustbox/web build
```

이 테스트는 합성 계정과 격리된 저장소/DB를 사용한다. 호스팅 Supabase Auth, 실제 R2 CORS 및 네트워크 환경의 검증은 별도로 필요하다.
