# Google 로그인 설정

Google 로그인은 Supabase Auth의 Google 제공자를 사용한다. 이메일 로그인과 기존 키링은 그대로 유지된다. 이 문서의 주소는 현재 수업용 배포 기준이며, 프로젝트 설정을 바꾸기 전 기존 값과 배포 URL을 확인한다.

## 1. Google Cloud

1. Google Cloud Console에서 프로젝트를 선택하거나 만들고 Google Auth Platform을 설정한다.
2. 학교 수업용으로 External / Testing을 사용한다면 테스트할 Google 계정을 테스트 사용자로 추가한다.
3. 웹 애플리케이션용 OAuth 클라이언트를 만든다. 승인된 리디렉션 URI에 Supabase Google 제공자 설정 화면에 표시된 콜백 주소를 추가한다. 현재 프로젝트의 형식은 `https://styjujroduitnimxcedo.supabase.co/auth/v1/callback`이다.
4. 클라이언트 ID와 클라이언트 보안 비밀번호를 Supabase 대시보드의 Google 제공자 설정에 직접 입력한다. 보안 비밀번호는 Git, 채팅, 브라우저 코드에 넣지 않는다.

## 2. Supabase

1. Authentication > Sign In / Providers > Google에서 Google 제공자를 활성화하고 OAuth 클라이언트 설정을 저장한다.
2. Authentication > URL Configuration에서 기존 설정을 보존하면서 웹 배포 주소 `https://trustbox-mvp-preview.vercel.app/`를 Redirect URLs에 추가한다. 로컬 개발 시 사용할 origin도 별도로 추가한다. URL 목록을 전체 교체하지 않는다.
3. Preview 또는 다른 도메인에서 로그인하려면 그 실제 주소도 명시적으로 허용해야 한다. Google에 등록하는 콜백 주소는 Supabase 주소이고, Supabase의 Redirect URLs는 사용자가 돌아갈 TrustBox 웹 주소다.

## 3. 검증

- 실제 Google 계정으로 로그인하고 웹 화면으로 복귀하는지 확인한다.
- 새로운 계정은 파일 보호 암호를 정해 개인키를 생성한다. 기존 사용자는 같은 Supabase 사용자 ID로 로그인되었는지 확인하고 기존 파일 보호 암호로 잠금을 해제한다.
- 이메일 주소가 다른 Google 계정은 별도의 계정이며 기존 파일·키링이 자동 이전되지 않는다. 같은 이메일로도 계정 연결은 제공자와 기존 계정 상태에 따라 확인해야 한다. 기존 키링을 삭제하거나 재생성하지 않는다.
- 로그인 취소, 허용하지 않은 계정과 리디렉션 설정 오류, 로그아웃 및 기존 이메일 로그인을 확인한다.

Google 로그인은 회원 인증이며 공개키 지문을 검증하지 않는다. 파일 공유 전 수신자의 공개키 지문과 발신자의 서명 키 지문은 기존처럼 별도 경로로 확인한다.
