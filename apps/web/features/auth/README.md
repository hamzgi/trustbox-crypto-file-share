# Authentication feature

PM 소유 영역. Supabase Auth 세션, 가입 후 키 생성, 암호화 개인키 번들 복원을 구현한다.

이메일 가입·로그인 또는 Google OAuth 로그인 후 키 등록 여부를 확인하고 브라우저에서 개인키를 생성하거나 잠금 해제한다. Google 로그인을 사용하려면 Supabase와 Google Cloud의 제공자 설정이 먼저 필요하다. 설정 방법은 `docs/google-login-setup.md`를 참고한다.

파일 보호 암호는 자동 생성된 개인키를 잠그며 로그인 수단과 별개로 입력한다. 개인키와 파일 보호 암호는 API로 전송하지 않는다. 로그아웃 또는 사용자 변경 시 메모리 참조를 해제한다.

최초 키 등록 UI는 create-only `POST /v1/keyring/initial`만 사용한다. 기존 upsert 엔드포인트로 폴백하지 않는다. 응답이 실패하거나 유실된 경우 자동으로 재생성하지 않고 먼저 기존 암호로 잠금 해제하도록 안내한다.
